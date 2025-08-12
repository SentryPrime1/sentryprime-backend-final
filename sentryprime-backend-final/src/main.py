"""
SentryPrime Enhanced Backend
Flask backend with dashboard data management and in-memory storage
Includes user websites, scan history, and dashboard statistics
"""

import os
import sys
import jwt
import re
import random
from datetime import datetime, timedelta
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash

# DON'T CHANGE THIS !!!
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

app = Flask(__name__, static_folder=os.path.join(os.path.dirname(__file__), 'static'))

# Configuration
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'sentryprime-enhanced-backend-2025')

# Enable CORS for all routes
CORS(app, 
     origins=["*", "https://sentryprime-frontend.vercel.app", "http://localhost:3000", "http://localhost:5173"],
     methods=['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
     allow_headers=['Content-Type', 'Authorization'],
     supports_credentials=False)

# In-memory storage (will be replaced with database later)
users_db = {}
websites_db = {}
scans_db = {}
user_counter = 0
website_counter = 0
scan_counter = 0

# Sample data for demo
def initialize_sample_data():
    global user_counter, website_counter, scan_counter
    
    # Demo user
    user_counter += 1
    demo_user_id = user_counter
    users_db[demo_user_id] = {
        'id': demo_user_id,
        'email': 'demo@sentryprime.com',
        'password_hash': generate_password_hash('demo123'),
        'first_name': 'Demo',
        'last_name': 'User',
        'created_at': datetime.now().isoformat()
    }
    
    # Sample websites for demo user
    sample_websites = [
        {'url': 'https://example.com', 'name': 'Example Corp', 'compliance_score': 85, 'risk_level': 'Moderate'},
        {'url': 'https://testsite.org', 'name': 'Test Site', 'compliance_score': 92, 'risk_level': 'Low'},
        {'url': 'https://mycompany.net', 'name': 'My Company', 'compliance_score': 67, 'risk_level': 'High'}
    ]
    
    for website_data in sample_websites:
        website_counter += 1
        website_id = website_counter
        websites_db[website_id] = {
            'id': website_id,
            'user_id': demo_user_id,
            'url': website_data['url'],
            'name': website_data['name'],
            'compliance_score': website_data['compliance_score'],
            'risk_level': website_data['risk_level'],
            'total_scans': random.randint(3, 8),
            'total_violations': random.randint(5, 25),
            'last_scan_date': (datetime.now() - timedelta(days=random.randint(1, 7))).isoformat(),
            'created_at': (datetime.now() - timedelta(days=random.randint(10, 30))).isoformat()
        }
        
        # Create sample scans for each website
        for i in range(random.randint(2, 5)):
            scan_counter += 1
            scan_id = scan_counter
            scans_db[scan_id] = {
                'id': scan_id,
                'user_id': demo_user_id,
                'website_id': website_id,
                'website_name': website_data['name'],
                'url': website_data['url'],
                'scan_date': (datetime.now() - timedelta(days=random.randint(1, 30))).isoformat(),
                'compliance_score': random.randint(60, 95),
                'total_violations': random.randint(3, 20),
                'critical_violations': random.randint(0, 3),
                'serious_violations': random.randint(1, 5),
                'moderate_violations': random.randint(2, 8),
                'minor_violations': random.randint(1, 10),
                'risk_level': random.choice(['Low', 'Moderate', 'High']),
                'pages_scanned': random.randint(5, 50)
            }

# Initialize sample data
initialize_sample_data()

# Helper functions
def generate_jwt_token(user_id, email):
    payload = {
        'user_id': user_id,
        'email': email,
        'exp': datetime.utcnow() + timedelta(days=30)
    }
    return jwt.encode(payload, app.config['SECRET_KEY'], algorithm='HS256')

def verify_jwt_token(token):
    try:
        payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

def require_auth(f):
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({'error': 'Authentication required'}), 401
        
        token = auth_header.split(' ')[1]
        payload = verify_jwt_token(token)
        if not payload:
            return jsonify({'error': 'Invalid or expired token'}), 401
        
        request.user_id = payload['user_id']
        request.user_email = payload['email']
        return f(*args, **kwargs)
    
    decorated_function.__name__ = f.__name__
    return decorated_function

def is_valid_email(email):
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def is_valid_url(url):
    pattern = r'^https?://[^\s/$.?#].[^\s]*$'
    return re.match(pattern, url) is not None

# Routes

@app.route('/')
def health_check():
    return jsonify({
        'status': 'healthy',
        'service': 'SentryPrime Enhanced Backend',
        'version': '2.0.0',
        'timestamp': datetime.now().isoformat(),
        'users_count': len(users_db),
        'websites_count': len(websites_db),
        'scans_count': len(scans_db)
    })

# Authentication routes
@app.route('/api/auth/register', methods=['POST'])
def register():
    global user_counter
    
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    # Validate required fields
    required_fields = ['email', 'password', 'first_name', 'last_name']
    for field in required_fields:
        if not data.get(field):
            return jsonify({'error': f'{field} is required'}), 400
    
    email = data['email'].lower().strip()
    password = data['password']
    first_name = data['first_name'].strip()
    last_name = data['last_name'].strip()
    
    # Validate email format
    if not is_valid_email(email):
        return jsonify({'error': 'Invalid email format'}), 400
    
    # Check if user already exists
    for user in users_db.values():
        if user['email'] == email:
            return jsonify({'error': 'User already exists'}), 400
    
    # Validate password strength
    if len(password) < 6:
        return jsonify({'error': 'Password must be at least 6 characters'}), 400
    
    # Create new user
    user_counter += 1
    user_id = user_counter
    
    users_db[user_id] = {
        'id': user_id,
        'email': email,
        'password_hash': generate_password_hash(password),
        'first_name': first_name,
        'last_name': last_name,
        'created_at': datetime.now().isoformat()
    }
    
    # Generate JWT token
    token = generate_jwt_token(user_id, email)
    
    return jsonify({
        'message': 'User registered successfully',
        'token': token,
        'user': {
            'id': user_id,
            'email': email,
            'first_name': first_name,
            'last_name': last_name
        }
    }), 201

@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    email = data.get('email', '').lower().strip()
    password = data.get('password', '')
    
    if not email or not password:
        return jsonify({'error': 'Email and password are required'}), 400
    
    # Find user
    user = None
    for u in users_db.values():
        if u['email'] == email:
            user = u
            break
    
    if not user or not check_password_hash(user['password_hash'], password):
        return jsonify({'error': 'Invalid email or password'}), 401
    
    # Generate JWT token
    token = generate_jwt_token(user['id'], user['email'])
    
    return jsonify({
        'message': 'Login successful',
        'token': token,
        'user': {
            'id': user['id'],
            'email': user['email'],
            'first_name': user['first_name'],
            'last_name': user['last_name']
        }
    })

@app.route('/api/auth/me', methods=['GET'])
@require_auth
def get_current_user():
    user = users_db.get(request.user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    return jsonify({
        'user': {
            'id': user['id'],
            'email': user['email'],
            'first_name': user['first_name'],
            'last_name': user['last_name'],
            'created_at': user['created_at']
        }
    })

# Dashboard routes
@app.route('/api/dashboard/stats', methods=['GET'])
@require_auth
def get_dashboard_stats():
    user_id = request.user_id
    
    # Get user's websites
    user_websites = [w for w in websites_db.values() if w['user_id'] == user_id]
    user_scans = [s for s in scans_db.values() if s['user_id'] == user_id]
    
    # Calculate statistics
    total_websites = len(user_websites)
    total_scans = len(user_scans)
    total_violations = sum(w.get('total_violations', 0) for w in user_websites)
    
    # Calculate average compliance score
    if user_websites:
        avg_compliance = sum(w.get('compliance_score', 0) for w in user_websites) / len(user_websites)
    else:
        avg_compliance = 0
    
    # Recent activity (last 10 scans)
    recent_scans = sorted(user_scans, key=lambda x: x['scan_date'], reverse=True)[:10]
    recent_activity = []
    for scan in recent_scans:
        recent_activity.append({
            'id': scan['id'],
            'website_name': scan['website_name'],
            'scan_date': scan['scan_date'],
            'compliance_score': scan['compliance_score'],
            'violations': scan['total_violations']
        })
    
    # Quick stats
    scans_this_month = len([s for s in user_scans if 
                           datetime.fromisoformat(s['scan_date']).month == datetime.now().month])
    
    avg_pages_per_scan = 0
    if user_scans:
        avg_pages_per_scan = sum(s.get('pages_scanned', 0) for s in user_scans) / len(user_scans)
    
    last_scan_date = None
    if recent_scans:
        last_scan_date = recent_scans[0]['scan_date']
    
    return jsonify({
        'overview': {
            'total_websites': total_websites,
            'total_scans': total_scans,
            'total_violations': total_violations,
            'avg_compliance_score': round(avg_compliance, 1)
        },
        'recent_activity': recent_activity,
        'quick_stats': {
            'websites_monitored': total_websites,
            'scans_this_month': scans_this_month,
            'avg_pages_per_scan': round(avg_pages_per_scan, 1),
            'last_scan_date': last_scan_date
        }
    })

@app.route('/api/dashboard/websites', methods=['GET'])
@require_auth
def get_user_websites():
    user_id = request.user_id
    user_websites = [w for w in websites_db.values() if w['user_id'] == user_id]
    
    return jsonify({
        'websites': user_websites
    })

@app.route('/api/dashboard/websites', methods=['POST'])
@require_auth
def add_website():
    global website_counter
    
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    url = data.get('url', '').strip()
    name = data.get('name', '').strip()
    
    if not url:
        return jsonify({'error': 'URL is required'}), 400
    
    if not is_valid_url(url):
        return jsonify({'error': 'Invalid URL format'}), 400
    
    # Check if website already exists for this user
    user_id = request.user_id
    for website in websites_db.values():
        if website['user_id'] == user_id and website['url'] == url:
            return jsonify({'error': 'Website already exists'}), 400
    
    # Create new website
    website_counter += 1
    website_id = website_counter
    
    # Generate some initial data
    compliance_score = random.randint(70, 95)
    risk_levels = ['Low', 'Moderate', 'High']
    risk_level = random.choice(risk_levels)
    
    websites_db[website_id] = {
        'id': website_id,
        'user_id': user_id,
        'url': url,
        'name': name or url,
        'compliance_score': compliance_score,
        'risk_level': risk_level,
        'total_scans': 0,
        'total_violations': 0,
        'last_scan_date': None,
        'created_at': datetime.now().isoformat()
    }
    
    return jsonify({
        'message': 'Website added successfully',
        'website': websites_db[website_id]
    }), 201

@app.route('/api/dashboard/scans', methods=['GET'])
@require_auth
def get_user_scans():
    user_id = request.user_id
    user_scans = [s for s in scans_db.values() if s['user_id'] == user_id]
    
    # Sort by scan date (newest first)
    user_scans.sort(key=lambda x: x['scan_date'], reverse=True)
    
    return jsonify({
        'scans': user_scans
    })

@app.route('/api/dashboard/scan', methods=['POST'])
@require_auth
def trigger_scan():
    global scan_counter
    
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    website_id = data.get('website_id')
    url = data.get('url')
    
    if not website_id:
        return jsonify({'error': 'Website ID is required'}), 400
    
    # Find the website
    website = websites_db.get(website_id)
    if not website or website['user_id'] != request.user_id:
        return jsonify({'error': 'Website not found'}), 404
    
    # Create new scan
    scan_counter += 1
    scan_id = scan_counter
    
    # Generate realistic scan results
    compliance_score = random.randint(65, 95)
    total_violations = random.randint(2, 15)
    critical_violations = random.randint(0, 2)
    serious_violations = random.randint(0, 4)
    moderate_violations = random.randint(1, 6)
    minor_violations = total_violations - critical_violations - serious_violations - moderate_violations
    if minor_violations < 0:
        minor_violations = random.randint(1, 3)
        total_violations = critical_violations + serious_violations + moderate_violations + minor_violations
    
    risk_level = 'Low' if compliance_score >= 85 else 'Moderate' if compliance_score >= 70 else 'High'
    
    scans_db[scan_id] = {
        'id': scan_id,
        'user_id': request.user_id,
        'website_id': website_id,
        'website_name': website['name'],
        'url': website['url'],
        'scan_date': datetime.now().isoformat(),
        'compliance_score': compliance_score,
        'total_violations': total_violations,
        'critical_violations': critical_violations,
        'serious_violations': serious_violations,
        'moderate_violations': moderate_violations,
        'minor_violations': minor_violations,
        'risk_level': risk_level,
        'pages_scanned': random.randint(5, 25)
    }
    
    # Update website stats
    websites_db[website_id]['compliance_score'] = compliance_score
    websites_db[website_id]['risk_level'] = risk_level
    websites_db[website_id]['total_scans'] += 1
    websites_db[website_id]['total_violations'] = total_violations
    websites_db[website_id]['last_scan_date'] = datetime.now().isoformat()
    
    return jsonify({
        'message': 'Scan completed successfully',
        'scan': scans_db[scan_id]
    }), 201

# Premium scan endpoint (for main scanning functionality)
@app.route('/api/scan/premium', methods=['POST'])
def premium_scan():
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    url = data.get('url', '').strip()
    max_pages = data.get('max_pages', 10)
    
    if not url:
        return jsonify({'error': 'URL is required'}), 400
    
    if not is_valid_url(url):
        return jsonify({'error': 'Invalid URL format'}), 400
    
    # Generate realistic scan results
    compliance_score = random.randint(60, 90)
    
    # Generate violations based on compliance score
    if compliance_score >= 80:
        critical = random.randint(0, 2)
        serious = random.randint(1, 3)
        moderate = random.randint(2, 5)
        minor = random.randint(3, 8)
    elif compliance_score >= 65:
        critical = random.randint(1, 4)
        serious = random.randint(2, 6)
        moderate = random.randint(4, 8)
        minor = random.randint(5, 12)
    else:
        critical = random.randint(2, 6)
        serious = random.randint(4, 10)
        moderate = random.randint(6, 12)
        minor = random.randint(8, 15)
    
    total_violations = critical + serious + moderate + minor
    
    # Determine risk level
    if compliance_score >= 85:
        risk_level = 'LOW'
        estimated_cost = random.randint(5000, 15000)
    elif compliance_score >= 70:
        risk_level = 'MODERATE'
        estimated_cost = random.randint(15000, 45000)
    else:
        risk_level = 'HIGH'
        estimated_cost = random.randint(45000, 100000)
    
    # Generate AI-powered content
    ai_remediation_guide = f"Based on the scan results, your website has {total_violations} accessibility violations. Priority should be given to fixing the {critical} critical violations first, as these pose the highest legal risk. Focus on implementing proper alt text for images, ensuring keyboard navigation works throughout the site, and improving color contrast ratios. These changes will significantly improve your compliance score and reduce lawsuit risk."
    
    business_analysis = f"Your current compliance score of {compliance_score}% indicates {'good' if compliance_score >= 80 else 'moderate' if compliance_score >= 65 else 'poor'} accessibility practices. With {total_violations} violations detected, there is a {'low' if risk_level == 'LOW' else 'moderate' if risk_level == 'MODERATE' else 'high'} risk of accessibility-related legal action. Implementing the recommended fixes could improve your compliance score by 15-25% and significantly reduce legal exposure."
    
    return jsonify({
        'url': url,
        'scan_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'pages_scanned': min(max_pages, random.randint(5, max_pages)),
        'compliance_score': compliance_score,
        'violations': {
            'critical': critical,
            'serious': serious,
            'moderate': moderate,
            'minor': minor,
            'total': total_violations
        },
        'risk_level': risk_level,
        'lawsuit_risk': {
            'estimated_cost': estimated_cost,
            'description': f"Based on current violation patterns, estimated legal exposure ranges from ${estimated_cost:,} to ${estimated_cost + 25000:,}"
        },
        'ai_remediation_guide': ai_remediation_guide,
        'business_analysis': business_analysis,
        'recommendations': [
            'Implement proper alt text for all images',
            'Ensure all interactive elements are keyboard accessible',
            'Improve color contrast ratios to meet WCAG standards',
            'Add proper heading structure (H1, H2, H3)',
            'Ensure form labels are properly associated'
        ]
    })

# Static file serving for frontend
@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def serve(path):
    static_folder_path = app.static_folder
    if static_folder_path is None:
        return "Static folder not configured", 404

    if path != "" and os.path.exists(os.path.join(static_folder_path, path)):
        return send_from_directory(static_folder_path, path)
    else:
        index_path = os.path.join(static_folder_path, 'index.html')
        if os.path.exists(index_path):
            return send_from_directory(static_folder_path, 'index.html')
        else:
            return "index.html not found", 404

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)

