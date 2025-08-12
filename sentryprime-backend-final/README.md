# SentryPrime Backend Final

Enhanced Flask backend with dashboard data management and authentication.

## Features

- User authentication with JWT tokens
- Dashboard API endpoints for statistics, websites, and scans
- Premium accessibility scanning with AI-powered analysis
- In-memory data storage (ready for database upgrade)
- CORS enabled for frontend integration
- Sample data for testing

## API Endpoints

### Authentication
- `POST /api/auth/register` - Register new user
- `POST /api/auth/login` - User login
- `GET /api/auth/me` - Get current user info

### Dashboard
- `GET /api/dashboard/stats` - Dashboard statistics
- `GET /api/dashboard/websites` - User's websites
- `POST /api/dashboard/websites` - Add new website
- `GET /api/dashboard/scans` - Scan history
- `POST /api/dashboard/scan` - Trigger new scan

### Scanning
- `POST /api/scan/premium` - Premium accessibility scan

## Demo Account

- Email: `demo@sentryprime.com`
- Password: `demo123`

## Local Development

```bash
cd sentryprime-backend-final
source venv/bin/activate
python src/main.py
```

## Deployment

Ready for Railway deployment with:
- `Procfile` for process definition
- `runtime.txt` for Python version
- `requirements.txt` with all dependencies

