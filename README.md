# GGX Backend

GGX (Good Gaming Exchange) backend service built with Python and Flask.

## Technology Stack

- **Python**: 3.10+
- **Framework**: Flask
- **Database ORM**: Flask-SQLAlchemy (SQLAlchemy 2.0+)
- **Migrations**: Flask-Migrate (Alembic)
- **Database Driver**: Psycopg 3 (`psycopg[binary]`)
- **Environment Management**: Python-dotenv

## Directory Structure

```text
ggx_backend/
│
├── app/
│   ├── __init__.py      # Flask application factory (create_app)
│   ├── config.py        # Multi-environment configuration loader
│   └── extensions.py    # Shared extension instances (db, migrate)
│
├── models/
│   └── __init__.py      # SQLAlchemy models package
│
├── routes/
│   └── __init__.py      # API route blueprints & registration
│
├── services/
│   └── __init__.py      # Business logic services package
│
├── migrations/          # Database migration scripts directory
│
├── tests/
│   └── __init__.py      # Backend test suite
│
├── .env.example         # Example environment variables template
├── .gitignore           # Git ignore rules
├── requirements.txt     # Python project dependencies
├── run.py               # Local Flask development entry point
└── README.md            # Backend documentation
```

## Getting Started

### 1. Create a Virtual Environment

```bash
cd ggx_backend
python -m venv .venv
```

Activate the virtual environment:
- **Windows (PowerShell)**: `.\.venv\Scripts\Activate.ps1`
- **Windows (CMD)**: `.\.venv\Scripts\activate.bat`
- **Linux/macOS**: `source .venv/bin/activate`

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure Environment Variables

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Set appropriate values in `.env` for your local environment:
- `FLASK_ENV`: `development`, `testing`, or `production`
- `SECRET_KEY`: A secure random secret key
- `DATABASE_URL`: PostgreSQL connection string (e.g. `postgresql+psycopg://user:password@localhost:5432/ggx_db`). If omitted or empty, an in-memory SQLite database is used for local startup without requiring an active database server.

### 4. Run the Development Server

```bash
python run.py
```

The server will start at `http://localhost:5000`.

## API Endpoints

### Health Check

- **Method**: `GET`
- **URL**: `/api/health`
- **Response**:
  ```json
  {
    "status": "healthy",
    "message": "GGX Backend is running",
    "service": "ggx-backend"
  }
  ```
