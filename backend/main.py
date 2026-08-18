from pathlib import Path
import os

from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST
from fastapi.responses import Response
import structlog

# Load server-side secrets before importing services that read them at startup.
load_dotenv(Path(__file__).with_name(".env"))

from api.health import router as health_router
from api.predict import router as predict_router
from api.rate_limited_predict import router as rate_limited_predict_router
from api.auth import router as auth_router
from api.metrics import router as metrics_router
from database import init_database

# Configure structured logging
structlog.configure(
    processors=[
        structlog.stdlib.filter_by_level,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.stdlib.PositionalArgumentsFormatter(),
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.UnicodeDecoder(),
        structlog.processors.JSONRenderer()
    ],
    context_class=dict,
    logger_factory=structlog.stdlib.LoggerFactory(),
    wrapper_class=structlog.stdlib.BoundLogger,
    cache_logger_on_first_use=True,
)

logger = structlog.get_logger()

# Prometheus metrics
prediction_counter = Counter('predictions_total', 'Total predictions', ['model', 'result'])
prediction_latency = Histogram('prediction_latency_seconds', 'Prediction latency')
api_key_validation_counter = Counter('api_key_validations_total', 'API key validations', ['result'])

# Rate limiter configuration
limiter = Limiter(key_func=get_remote_address)

def _rate_limit_exceeded_handler(request: Request, exc: RateLimitExceeded):
    logger.warning("Rate limit exceeded", client_ip=get_remote_address(request))
    return JSONResponse(
        status_code=429,
        content={"detail": "Rate limit exceeded. Please try again later."}
    )

app = FastAPI(
    title="AI Security Intelligence Platform V2",
    version="2.0.0",
    description="Production-grade AI URL Detection API"
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# The dashboard is a separate static page during development.  Allow it to
# call this API whether it is opened from FastAPI itself or a local web server.
# Production CORS configuration - restrict origins in production
ALLOWED_ORIGINS = os.getenv("ALLOWED_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000,http://127.0.0.1:5501,http://localhost:5501,http://127.0.0.1:56770").split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS", "PUT", "DELETE"],
    allow_headers=["*"],
    expose_headers=["X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset"],
)

app.include_router(health_router)
app.include_router(predict_router)
app.include_router(rate_limited_predict_router)
app.include_router(auth_router)
app.include_router(metrics_router)


@app.on_event("startup")
def initialise_postgres():
    try:
        if init_database():
            print("PostgreSQL authentication database is ready.")
        else:
            print("PostgreSQL is not configured; guest scanner remains available.")
    except Exception as exc:
        print(f"PostgreSQL setup failed; guest scanner remains available. ({exc})")
        # Continue startup even if PostgreSQL fails


@app.on_event("startup")
def warm_up_ollama():
    """Warm up Ollama model at startup to reduce first-request latency."""
    try:
        import requests
        ollama_base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
        ollama_model = os.getenv("OLLAMA_MODEL", "llama3.2:1b")
        
        print(f"Warming up Ollama model: {ollama_model}...")
        response = requests.post(
            f"{ollama_base_url}/api/generate",
            json={
                "model": ollama_model,
                "prompt": "warm up",
                "stream": False,
                "keep_alive": "30m"
            },
            timeout=60
        )
        
        if response.status_code == 200:
            print(f"Ollama warm-up successful: {ollama_model}")
        else:
            print(f"Ollama warm-up failed: {response.status_code}")
    except Exception as e:
        print(f"Ollama warm-up failed (non-fatal): {e}")


@app.get("/api", include_in_schema=False)
def api_home():
    return {
        "message": "AI Security Intelligence Platform V2 is Running 🚀",
        "status": "success"
    }


# Serve the dashboard from the same application so the trained-model API and
# frontend work together without a separate frontend server.
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
if FRONTEND_DIR.is_dir():
    @app.get("/login", include_in_schema=False)
    def login_page():
        return FileResponse(FRONTEND_DIR / "login.html")

    @app.get("/dashboard", include_in_schema=False)
    def dashboard():
        return FileResponse(FRONTEND_DIR / "dashboard.html")

    @app.get("/", include_in_schema=False)
    def home_page():
        return FileResponse(FRONTEND_DIR / "dashboard.html")

    # Mount static directories only if they exist
    css_dir = FRONTEND_DIR / "css"
    if css_dir.is_dir():
        app.mount("/css", StaticFiles(directory=css_dir), name="css")
    
    js_dir = FRONTEND_DIR / "js"
    if js_dir.is_dir():
        app.mount("/js", StaticFiles(directory=js_dir), name="js")
    
    images_dir = FRONTEND_DIR / "images"
    if images_dir.is_dir():
        app.mount("/images", StaticFiles(directory=images_dir), name="images")
    
    shared_dir = FRONTEND_DIR / "shared"
    if shared_dir.is_dir():
        app.mount("/shared", StaticFiles(directory=shared_dir), name="shared")
