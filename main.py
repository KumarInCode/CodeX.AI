from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .routes import analyze, export

app = FastAPI(
    title="Code Analysis API",
    description="Analyze code for style, best practices, and security vulnerabilities",
    version="1.0.0"
)

# Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Routers
app.include_router(analyze.router, prefix="/analysis", tags=["Analysis"])
app.include_router(export.router, prefix="/export", tags=["Export"])

if __name__ == "__main__":
    print("Run with: uvicorn app.main:app --reload")
