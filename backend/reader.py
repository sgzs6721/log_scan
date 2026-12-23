"""Standalone read-only reader. Also runs over SSH using a constant command and JSON stdin."""
import base64
import fnmatch
import hashlib
import json
import os
import re
import stat
import sys


def marker(stream, end):
    start = max(end - 128, 0)
    stream.seek(start)
    return hashlib.sha256(stream.read(end - start)).hexdigest()


def matcher(rule):
    pattern = rule['pattern']
    if rule['mode'] == 'regex':
        return re.compile(pattern).fullmatch
    if rule['mode'] == 'glob':
        return lambda name: fnmatch.fnmatchcase(name, pattern)
    return lambda name: name == pattern


def read(request):
    root = request['path']
    matches = [matcher(rule) for rule in request.get('rules', [request])]
    positions = request['positions']
    remaining = request['limit']
    files = []
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in os.listdir(directory):
            if name.startswith('.') or name.endswith(('.gz','.zip','.xz','.bz2')):
                continue
            if not any(match(name) for match in matches):
                continue
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if stat.S_ISREG(info.st_mode):
                files.append((info.st_mtime_ns, name))
        if not files:
            raise ValueError('没有匹配的普通日志文件，请核对目录和匹配规则')
        if len(files) > 200:
            raise ValueError('匹配超过 200 个文件，请缩小范围')
        result = []
        seen = set()
        for _, name in sorted(files):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            with os.fdopen(fd, 'rb') as stream:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    continue
                key = '%s:%s' % (info.st_dev, info.st_ino)
                if key in seen:
                    continue
                seen.add(key)
                previous = positions.get(key, {})
                start = previous.get('end', 0)
                generation = previous.get('generation', 0)
                reason = '续读' if previous else '首次'
                if start > info.st_size or (start and marker(stream, start) != previous['anchor']):
                    start = 0
                    generation += 1
                    reason = '截断或改写'
                stream.seek(start)
                data = stream.read(min(remaining, info.st_size-start))
                # Commit whole lines only. A live writer may be midway through a UTF-8 character.
                if data and not data.endswith(b'\n'):
                    data = data[:data.rfind(b'\n')+1]
                end = start + len(data)
                if not data and remaining and info.st_size > start:
                    reason = '等待换行或调大单次上限'
                if data and not stream_marker_matches(stream, start, data):
                    raise ValueError('读取期间文件发生变化，请重试')
                result.append(dict(key=key, name=name, size=info.st_size, start=start, end=end,
                                   generation=generation, reason=reason, anchor=marker(stream,end),
                                   content=base64.b64encode(data).decode('ascii')))
                remaining -= len(data)
        return result
    finally:
        os.close(directory)


def stream_marker_matches(stream, start, data):
    stream.seek(start)
    return stream.read(len(data)) == data


if __name__ == '__main__':
    try:
        print(json.dumps(read(json.load(sys.stdin))))
    except (OSError, ValueError, re.error) as exc:
        print(json.dumps({'error': str(exc)}))
