import os

# INTENTIONALLY WEAK - for JWT attack demonstrations
SECRET_KEY = "supersecretkey123"
JWT_ALGORITHM = "HS256"

# Database
DATABASE = "securevault.db"

# Server
DEBUG = True
HOST = "0.0.0.0"
PORT = 5001
