import os
import uvicorn

os.umask(0o077)
uvicorn.run('backend.api:app', host='127.0.0.1',port=int(os.getenv('PORT', '8787')))
