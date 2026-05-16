import os
import time
import logging
import sqlite3
import json
import threading
import time
from datetime import datetime
from contextlib import contextmanager
from functools import wraps

from flask import current_app
from flask import Flask, render_template, jsonify, request, redirect, url_for, flash, make_response
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user

# Application Configuration
app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'dev-key-change-in-production')

# Security Extensions
bcrypt = Bcrypt(app)

# Login Manager Setup
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please log in to access this page.'

# Database Configuration
DATABASE = os.environ.get('DATABASE_PATH', 'database.db')
MAX_DB_RETRIES = 3
DB_RETRY_DELAY = 1  # seconds
DB_TIMEOUT = 30  # seconds - Added missing constant

# Logging Configuration
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

DB_PATH = os.path.join(os.path.dirname(__file__), 'database.db')

def ensure_tables():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    # Create logs table if missing (optional safeguard)
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        resident_id TEXT,
        name TEXT,
        timestamp TEXT,
        status TEXT,
        is_recognized INTEGER
    )
    ''')
    # Create visitor_cards table for labeled visitor cards
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS visitor_cards (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        card_no TEXT UNIQUE NOT NULL,
        resident_name TEXT NOT NULL
    )
    ''')
    conn.commit()
    conn.close()

ensure_tables()


class DatabaseManager:
    @staticmethod
    @contextmanager
    def get_connection():
        """Context manager for database connections with retry logic."""
        conn = None
        for attempt in range(MAX_DB_RETRIES):
            try:
                conn = sqlite3.connect(DATABASE, timeout=DB_TIMEOUT)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute(f"PRAGMA busy_timeout={DB_TIMEOUT * 1000};")
                conn.execute("PRAGMA foreign_keys=ON;")
                yield conn
                conn.commit()
                return
            except sqlite3.Error as e:
                logger.error(f"DB connection attempt {attempt + 1} failed: {e}")
                if conn:
                    conn.rollback()
                if attempt == MAX_DB_RETRIES - 1:
                    raise
                time.sleep(1)
            finally:
                if conn:
                    conn.close()

    @staticmethod
    def init_database():
        """Initialize core database tables like users and logs."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                # Create users table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS users (
                        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE NOT NULL,
                        password_hash TEXT NOT NULL,
                        full_name TEXT NOT NULL,
                        role TEXT NOT NULL CHECK(role IN ('user', 'admin')),
                        is_archived INTEGER DEFAULT 0 CHECK(is_archived IN (0, 1)),
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                # Create logs table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS logs (
                        log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        resident_id TEXT NOT NULL,
                        name TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        status TEXT NOT NULL CHECK(status IN ('Enter', 'Exit')),
                        is_recognized INTEGER DEFAULT 1,
                        notes TEXT,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                # Create last_status table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS last_status (
                        resident_id TEXT PRIMARY KEY,
                        status TEXT NOT NULL,
                        timestamp TEXT NOT NULL
                    )
                ''')
        except sqlite3.Error as e:
            logger.error(f"Core database init failed: {e}")
            raise


    @staticmethod
    def create_enhanced_tables():
        """Create enhanced tables for visitor information tracking."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                
                # Enhanced visitor information table (for future use)
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS visitor_details (
                        visitor_id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        contact_number TEXT,
                        address TEXT,
                        purpose_of_visit TEXT,
                        host_resident_id TEXT,
                        emergency_contact TEXT,
                        vehicle_number TEXT,
                        id_type TEXT,
                        id_number TEXT,
                        photo_path TEXT,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        is_blacklisted INTEGER DEFAULT 0 CHECK(is_blacklisted IN (0, 1)),
                        notes TEXT
                    )
                ''')
                
                # Daily archive table for old logs
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS archived_logs (
                        archive_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        original_log_id INTEGER,
                        resident_id TEXT NOT NULL,
                        name TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        status TEXT NOT NULL CHECK(status IN ('Enter', 'Exit')),
                        is_recognized INTEGER DEFAULT 1 CHECK(is_recognized IN (0, 1)),
                        archived_date DATE DEFAULT (date('now')),
                        created_at TIMESTAMP
                    )
                ''')
                
                # System configuration table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS system_config (
                        config_key TEXT PRIMARY KEY,
                        config_value TEXT NOT NULL,
                        description TEXT,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                
                # Insert default configuration
                cursor.execute('''
                    INSERT OR IGNORE INTO system_config (config_key, config_value, description)
                    VALUES 
                    ('log_archive_days', '30', 'Number of days after which logs are archived'),
                    ('visitor_data_retention_days', '365', 'Number of days to retain visitor data'),
                    ('auto_archive_enabled', '1', 'Enable automatic log archiving')
                ''')
                
                # Create indexes for performance
                indexes = [
                    "CREATE INDEX IF NOT EXISTS idx_visitor_details_name ON visitor_details(name)",
                    "CREATE INDEX IF NOT EXISTS idx_archived_logs_date ON archived_logs(archived_date)",
                    "CREATE INDEX IF NOT EXISTS idx_archived_logs_resident ON archived_logs(resident_id)",
                ]
                
                for index in indexes:
                    try:
                        cursor.execute(index)
                    except sqlite3.Error as e:
                        logger.warning(f"Could not create index: {str(e)}")
                        
        except sqlite3.Error as e:
            logger.error(f"Enhanced database setup failed: {str(e)}")
            raise
    
    @staticmethod
    def archive_old_logs():
        """Archive logs older than configured days."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                
                # Get archive configuration
                cursor.execute("SELECT config_value FROM system_config WHERE config_key = 'log_archive_days'")
                result = cursor.fetchone()
                archive_days = int(result[0]) if result else 30
                
                # Move old logs to archive
                cursor.execute('''
                    INSERT INTO archived_logs (original_log_id, resident_id, name, timestamp, status, is_recognized, created_at)
                    SELECT log_id, resident_id, name, timestamp, status, is_recognized, created_at
                    FROM logs
                    WHERE date(timestamp) <= date('now', '-{} days')
                '''.format(archive_days))
                
                archived_count = cursor.rowcount
                
                # Delete archived logs from main table
                cursor.execute('''
                    DELETE FROM logs
                    WHERE date(timestamp) <= date('now', '-{} days')
                '''.format(archive_days))
                
                logger.info(f"Archived {archived_count} log entries older than {archive_days} days")
                return archived_count
                
        except sqlite3.Error as e:
            logger.error(f"Log archiving failed: {str(e)}")
            return 0
            


class User(UserMixin):
    """Enhanced User model with better encapsulation."""
    
    def __init__(self, user_id, username, full_name, role):
        self.id = user_id
        self.username = username
        self.full_name = full_name
        self.role = role
    
    @staticmethod
    def get_by_id(user_id):
        """Get user by ID."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT user_id, username, full_name, role FROM users WHERE user_id = ? AND is_archived = 0", 
                    (user_id,)
                )
                row = cursor.fetchone()
                if row:
                    return User(row["user_id"], row["username"], row["full_name"], row["role"])
        except sqlite3.Error as e:
            logger.error(f"Error fetching user {user_id}: {str(e)}")
        return None
    
    @staticmethod
    def authenticate(username, password):
        """Authenticate user with username and password."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT user_id, username, full_name, role, password_hash FROM users WHERE username = ? AND is_archived = 0", 
                    (username.strip(),)
                )
                user_data = cursor.fetchone()
                
                if user_data and bcrypt.check_password_hash(user_data['password_hash'], password):
                    return User(
                        user_data['user_id'], 
                        user_data['username'], 
                        user_data['full_name'], 
                        user_data['role']
                    )
        except sqlite3.Error as e:
            logger.error(f"Authentication error for user {username}: {str(e)}")
        return None


class UserService:
    """Service class for user-related operations."""
    
    @staticmethod
    def create_user(username, password, full_name, role='user'):
        """Create a new user with validation."""
        if not all([username, password, full_name]):
            return False
            
        if len(username) < 3 or len(password) < 6:
            return False
            
        try:
            password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "INSERT INTO users (username, password_hash, full_name, role) VALUES (?, ?, ?, ?)",
                    (username, password_hash, full_name, role)
                )
                return True
        except sqlite3.IntegrityError:
            return False
        except sqlite3.Error as e:
            logger.error(f"Error creating user {username}: {str(e)}")
            return False
    
    @staticmethod
    def get_all_users(include_archived=False):
        """Get all users."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                query = "SELECT * FROM users"
                if not include_archived:
                    query += " WHERE is_archived = 0"
                query += " ORDER BY username"
                cursor.execute(query)
                return cursor.fetchall()
        except sqlite3.Error as e:
            logger.error(f"Error fetching users: {str(e)}")
            return []
    
    @staticmethod
    def get_archived_users():
        """Get all archived users."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM users WHERE is_archived = 1 ORDER BY username")
                return cursor.fetchall()
        except sqlite3.Error as e:
            logger.error(f"Error fetching archived users: {str(e)}")
            return []
    
    @staticmethod
    def archive_user(user_id):
        """Archive a user."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("UPDATE users SET is_archived = 1 WHERE user_id = ?", (user_id,))
                return cursor.rowcount > 0
        except sqlite3.Error as e:
            logger.error(f"Error archiving user {user_id}: {str(e)}")
            return False
    
    @staticmethod
    def restore_user(user_id):
        """Restore an archived user."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("UPDATE users SET is_archived = 0 WHERE user_id = ?", (user_id,))
                return cursor.rowcount > 0
        except sqlite3.Error as e:
            logger.error(f"Error restoring user {user_id}: {str(e)}")
            return False
    
    @staticmethod
    def update_user_role(user_id, role):
        """Update user role."""
        if role not in ['user', 'admin']:
            return False
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("UPDATE users SET role = ? WHERE user_id = ?", (role, user_id))
                return cursor.rowcount > 0
        except sqlite3.Error as e:
            logger.error(f"Error updating user {user_id} role: {str(e)}")
            return False


class LogService:
    """Service class for log-related operations."""

    @staticmethod
    def get_analytics_data_with_history():
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()

            # total residents / visitors
            cursor.execute("SELECT COUNT(*) as total_residents FROM logs WHERE is_recognized=1")
            total_residents = cursor.fetchone()['total_residents'] or 0

            cursor.execute("SELECT COUNT(*) as total_visitors FROM logs WHERE is_recognized=0")
            total_visitors = cursor.fetchone()['total_visitors'] or 0

            # daily trends
            cursor.execute("""
                SELECT DATE(timestamp) as log_date,
                       SUM(CASE WHEN is_recognized=1 THEN 1 ELSE 0 END) as residents_count,
                       SUM(CASE WHEN is_recognized=0 THEN 1 ELSE 0 END) as visitors_count
                FROM logs
                WHERE timestamp >= DATE('now', '-30 day')
                GROUP BY DATE(timestamp)
                ORDER BY DATE(timestamp)
            """)
            daily_trends = [dict(row) for row in cursor.fetchall()]

            # recent visitors
            cursor.execute("""
                SELECT resident_id, name, timestamp
                FROM logs
                WHERE is_recognized=0
                ORDER BY timestamp DESC LIMIT 20
            """)
            recent_visitors = [dict(row) for row in cursor.fetchall()]

            return {
                'total_residents': total_residents,
                'total_visitors': total_visitors,
                'daily_trends': daily_trends,
                'recent_visitors': recent_visitors
            }
        except sqlite3.Error as e:
            logger.error(f"Error fetching analytics data: {str(e)}")
        return {
            'total_residents': 0,
            'total_visitors': 0,
            'daily_trends': [],
            'recent_visitors': []
        }


    @staticmethod                        # <— now outside the above function
    def count_residents():
        """Count total recognized log entries."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT COUNT(*) as cnt FROM logs WHERE is_recognized = 1")
                result = cursor.fetchone()
                return result['cnt'] if result else 0
        except sqlite3.Error as e:
            logger.error(f"Error counting residents: {str(e)}")
            return 0
    
    @staticmethod
    def get_recent_logs(limit=50):
        """Return the most recent logs for realtime display (residents + visitors)."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT 
                        log_id,
                        resident_id,
                        name,
                        timestamp,
                        status,
                        is_recognized
                    FROM logs
                    ORDER BY datetime(timestamp) DESC
                    LIMIT ?
                """, (limit,))
                return [dict(row) for row in cursor.fetchall()]
        except sqlite3.Error as e:
            logger.error(f"Error fetching recent logs: {str(e)}")
            return []


    @staticmethod
    def get_analytics_data():
        """Simple alias to get_analytics_data_with_history for backward compatibility."""
        return LogService.get_analytics_data_with_history()

    @staticmethod
    def get_summary_stats():
        """Return a basic summary for dashboard (fallback)."""
        return LogService.get_enhanced_summary_stats()
    
    @staticmethod
    def update_last_status(resident_id, status, timestamp):
        """Update the last known status for a resident/visitor"""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                               INSERT INTO last_status (resident_id, status, timestamp)
                               VALUES (?, ?, ?)
                               ON CONFLICT(resident_id)
                               DO UPDATE SET status=excluded.status, timestamp=excluded.timestamp
                               """, (resident_id, status, timestamp))
                return True
        except sqlite3.Error as e:
            logger.error(f"Error updating last status: {str(e)}")
            return False
    
    @staticmethod
    def get_last_status(resident_id):
        """Return the last status for this resident/visitor"""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT status FROM last_status WHERE resident_id = ?",
                    (resident_id,)
                )
                row = cursor.fetchone()
                if row:
                    return row['status']
                else:
                    # Default to 'Exit' so first scan becomes 'Enter'
                    return 'Exit'
        except sqlite3.Error as e:
            logger.error(f"Error getting last status for {resident_id}: {str(e)}")
            return 'Exit'

    @staticmethod
    def create_log_entry(resident_id, name, timestamp, status, is_recognized):
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()

                if status == 'Enter':
                    cursor.execute("""
                        SELECT log_id FROM logs
                        WHERE resident_id = ? AND status = 'Enter'
                    """, (resident_id,))
                    existing = cursor.fetchone()

                    if not existing:
                        cursor.execute("""
                            INSERT INTO logs (resident_id, name, timestamp, status, is_recognized)
                            VALUES (?, ?, ?, 'Enter', ?)
                        """, (resident_id, name, timestamp, is_recognized))

                elif status == 'Exit':
                    cursor.execute("""
                        UPDATE logs
                        SET status = 'Exit', timestamp = ?
                        WHERE resident_id = ? AND status = 'Enter'
                    """, (timestamp, resident_id))

                    # ✅ Fallback: if no row was updated, create one
                    if cursor.rowcount == 0:
                        cursor.execute("""
                            INSERT INTO logs (resident_id, name, timestamp, status, is_recognized)
                            VALUES (?, ?, ?, 'Exit', ?)
                        """, (resident_id, name, timestamp, is_recognized))

                conn.commit()
                return True

        except Exception as e:
            logger.error(f"Log entry error: {e}")
            return False

    
    @staticmethod
    def get_breakdown_stats():
        """Get breakdown of residents vs visitors."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                
                # Get residents count (recognized users currently inside)
                cursor.execute('''
                    SELECT COUNT(*) as residents_inside
                    FROM last_status ls
                    JOIN logs l ON ls.resident_id = l.resident_id
                    WHERE ls.status = 'Enter' 
                    AND l.is_recognized = 1
                    AND l.log_id = (
                        SELECT MAX(log_id) 
                        FROM logs l2 
                        WHERE l2.resident_id = ls.resident_id
                    )
                ''')
                residents_result = cursor.fetchone()
                
                # Get visitors count (unrecognized users currently inside)
                cursor.execute('''
                    SELECT COUNT(*) as visitors_inside
                    FROM last_status ls
                    JOIN logs l ON ls.resident_id = l.resident_id
                    WHERE ls.status = 'Enter' 
                    AND l.is_recognized = 0
                    AND l.log_id = (
                        SELECT MAX(log_id) 
                        FROM logs l2 
                        WHERE l2.resident_id = ls.resident_id
                    )
                ''')
                visitors_result = cursor.fetchone()
                
                return {
                    'residents_inside': residents_result['residents_inside'] if residents_result else 0,
                    'visitors_inside': visitors_result['visitors_inside'] if visitors_result else 0
                }
        except sqlite3.Error as e:
            logger.error(f"Error fetching breakdown stats: {str(e)}")
            return {'residents_inside': 0, 'visitors_inside': 0}
    
    @staticmethod
    def get_enhanced_summary_stats():
        """Get enhanced summary statistics with current occupancy."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                
                # Today's entries and exits
                cursor.execute('''
                    SELECT 
                        COUNT(CASE WHEN status='Enter' THEN 1 END) as entries_today,
                        COUNT(CASE WHEN status='Exit' THEN 1 END) as exits_today
                    FROM logs 
                    WHERE date(timestamp) = date('now')
                ''')
                daily_stats = cursor.fetchone()
                
                # Current occupancy breakdown
                breakdown = LogService.get_breakdown_stats()
                
                # Total registered residents
                cursor.execute('SELECT COUNT(*) as total_residents FROM users WHERE is_archived = 0')
                residents_result = cursor.fetchone()
                
                return {
                    'entries_today': daily_stats['entries_today'] if daily_stats else 0,
                    'exits_today': daily_stats['exits_today'] if daily_stats else 0,
                    'current_residents_inside': breakdown['residents_inside'],
                    'current_visitors_inside': breakdown['visitors_inside'],
                    'total_registered_residents': residents_result['total_residents'] if residents_result else 0,
                    'current_total_inside': breakdown['residents_inside'] + breakdown['visitors_inside']
                }
        except sqlite3.Error as e:
            logger.error(f"Error fetching enhanced summary stats: {str(e)}")
            return {}
    
    @staticmethod
    def get_analytics_data_with_history():
        """Get analytics data including historical data and visitor info."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                
                # Overall counts
                cursor.execute('''
                    SELECT 
                        SUM(CASE WHEN is_recognized = 1 THEN 1 ELSE 0 END) as total_residents,
                        SUM(CASE WHEN is_recognized = 0 THEN 1 ELSE 0 END) as total_visitors
                    FROM logs
                ''')
                overall = cursor.fetchone()
                
                # Daily trends for the last 30 days
                cursor.execute('''
                    SELECT 
                        date(timestamp) as log_date,
                        SUM(CASE WHEN is_recognized = 1 THEN 1 ELSE 0 END) as residents_count,
                        SUM(CASE WHEN is_recognized = 0 THEN 1 ELSE 0 END) as visitors_count
                    FROM logs 
                    WHERE date(timestamp) >= date('now', '-30 days')
                    GROUP BY date(timestamp)
                    ORDER BY log_date ASC
                ''')
                daily_trends = [dict(row) for row in cursor.fetchall()]
                
                # Recent visitor details (unrecognized entries)
                cursor.execute('''
                    SELECT 
                        resident_id,
                        name,
                        timestamp,
                        'Contact and address info will be available in future updates' as notes
                    FROM logs 
                    WHERE is_recognized = 0 
                    ORDER BY log_id DESC 
                    LIMIT 50
                ''')
                recent_visitors = [dict(row) for row in cursor.fetchall()]
                
                return {
                    'total_residents': overall['total_residents'] if overall else 0,
                    'total_visitors': overall['total_visitors'] if overall else 0,
                    'daily_trends': daily_trends,
                    'recent_visitors': recent_visitors
                }
        except sqlite3.Error as e:
            logger.error(f"Error fetching analytics data: {str(e)}")
            return {'total_residents': 0, 'total_visitors': 0, 'daily_trends': [], 'recent_visitors': []}

    @staticmethod
    def count_residents():
        """Count total recognized log entries."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT COUNT(*) as cnt FROM logs WHERE is_recognized = 1")
                result = cursor.fetchone()
                return result['cnt'] if result else 0
        except sqlite3.Error as e:
            logger.error(f"Error counting residents: {str(e)}")
            return 0

    @staticmethod
    def count_visitors():
        """Count total unrecognized (visitor) log entries."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT COUNT(*) as cnt FROM logs WHERE is_recognized = 0")
                result = cursor.fetchone()
                return result['cnt'] if result else 0
        except sqlite3.Error as e:
            logger.error(f"Error counting visitors: {str(e)}")
            return 0

    @staticmethod
    def get_daily_trends():
        """Daily trends for last 30 days."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT date(timestamp) as log_date,
                           SUM(CASE WHEN is_recognized=1 THEN 1 ELSE 0 END) as residents_count,
                           SUM(CASE WHEN is_recognized=0 THEN 1 ELSE 0 END) as visitors_count
                    FROM logs
                    WHERE date(timestamp) >= date('now','-30 day')
                    GROUP BY date(timestamp)
                    ORDER BY log_date
                """)
                return [dict(row) for row in cursor.fetchall()]
        except sqlite3.Error as e:
            logger.error(f"Error fetching daily trends: {str(e)}")
            return []

    @staticmethod
    def get_recent_visitors(limit=50):
        """Recent visitor logs."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT resident_id,name,timestamp,status
                    FROM logs
                    WHERE is_recognized = 0
                    ORDER BY timestamp DESC
                    LIMIT ?
                """, (limit,))
                return [dict(row) for row in cursor.fetchall()]
        except sqlite3.Error as e:
            logger.error(f"Error fetching recent visitors: {str(e)}")
            return []

    @staticmethod
    def get_visitor_details(visitor_id):
        """Get details for a single visitor: total visits, last 5 logs etc."""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT resident_id,name,timestamp,status
                    FROM logs
                    WHERE resident_id = ?
                    ORDER BY timestamp DESC
                    LIMIT 5
                """, (visitor_id,))
                visits = [dict(row) for row in cursor.fetchall()]
                cursor.execute("""
                    SELECT COUNT(*) as total_visits
                    FROM logs
                    WHERE resident_id = ?
                """, (visitor_id,))
                total_visits = cursor.fetchone()['total_visits']
                return {'visitor_id': visitor_id, 'total_visits': total_visits, 'last_visits': visits}
        except sqlite3.Error as e:
            logger.error(f"Error fetching visitor details: {str(e)}")
            return None



    
@staticmethod
def admin_required(f):
    """Decorator to require admin role."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            flash('Access Denied: Admin privileges required.', 'error')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function


# Flask-Login user loader
@login_manager.user_loader
def load_user(user_id):
    return User.get_by_id(user_id)


# Routes
@app.route('/')
@login_required
def index():
    """Main dashboard page."""
    return render_template('dashboard.html', username=current_user.username)

@app.route('/logs')
@login_required
def logs():
    logs = LogService.get_recent_logs()
    for l in logs:
        l['is_recognized'] = int(l['is_recognized'])
    return render_template('logs.html', username=current_user.username, logs=logs)





@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login."""
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        
        if not username or not password:
            flash('Username and password are required.', 'error')
            return render_template('login.html')
        
        user = User.authenticate(username, password)
        if user:
            login_user(user)
            next_page = request.args.get('next')
            return redirect(next_page) if next_page else redirect(url_for('index'))
        else:
            flash('Invalid username or password.', 'error')
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    """User logout."""
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

@app.route('/reports')
@login_required
def reports():
    """Reports page."""
    return render_template('reports.html')

@app.route('/api/debug/system_status')
@login_required
def system_status():
    """Comprehensive system status and debugging"""
    try:
        with DatabaseManager.get_connection() as conn:
            cursor = conn.cursor()
            
            # Recent logs
            cursor.execute("""
                SELECT log_id, resident_id, name, timestamp, status, is_recognized
                FROM logs 
                ORDER BY log_id DESC 
                LIMIT 20
            """)
            recent_logs = [dict(row) for row in cursor.fetchall()]
            
            # Duplicate analysis
            cursor.execute("""
                SELECT resident_id, name, COUNT(*) as count,
                       MIN(timestamp) as first_seen,
                       MAX(timestamp) as last_seen
                FROM logs 
                WHERE timestamp >= datetime('now', '-10 minutes')
                GROUP BY resident_id, name
                HAVING COUNT(*) > 1
                ORDER BY count DESC
            """)
            duplicates = [dict(row) for row in cursor.fetchall()]
            
            # Current status counts
            cursor.execute("""
                SELECT status, COUNT(*) as count 
                FROM last_status 
                GROUP BY status
            """)
            status_counts = {row['status']: row['count'] for row in cursor.fetchall()}
            
            return jsonify({
                'recent_logs_count': len(recent_logs),
                'recent_logs': recent_logs,
                'duplicate_analysis': duplicates,
                'current_status': status_counts,
                'recent_events_tracking': list(getattr(app, 'recent_events', {}).keys())
            })
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/generate_report', methods=['POST'])
@login_required
def generate_report():
    try:
        data = request.get_json()
        start_date = data.get('start_date')
        end_date = data.get('end_date')
        report_type = data.get('report_type', 'all')

        with DatabaseManager.get_connection() as conn:
            cursor = conn.cursor()
            query = """
                SELECT timestamp, resident_id, name, status, is_recognized
                FROM logs
                WHERE date(timestamp) BETWEEN date(?) AND date(?)
            """
            params = [start_date, end_date]

            if report_type == 'resident':
                query += " AND is_recognized = 1"
            elif report_type == 'visitor':
                query += " AND is_recognized = 0"

            cursor.execute(query, params)
            logs = [dict(row) for row in cursor.fetchall()]

        return jsonify(logs)

    except Exception as e:
        current_app.logger.error(f"Error generating report: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/enhanced_analytics')
@login_required
def enhanced_analytics():
    try:
        data = LogService.get_analytics_data_with_history()
        return jsonify(data)
    except Exception as e:
        current_app.logger.error(f"Enhanced analytics error: {e}")
        return jsonify({
            'total_residents':0,
            'total_visitors':0,
            'daily_trends':[],
            'recent_visitors':[],
            'error': str(e)
        }), 500


@app.route('/api/visitor_details/<visitor_id>')
@login_required
def visitor_details(visitor_id):
    visitor_data = LogService.get_visitor_details(visitor_id)
    if not visitor_data:
        return jsonify({'error': 'Visitor not found'}), 404
    return jsonify(visitor_data)



@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration."""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        full_name = request.form.get('full_name', '').strip()
        
        # Input validation
        if not all([username, password, full_name]):
            flash('All fields are required.', 'error')
            return render_template('register.html')
        
        if len(username) < 3:
            flash('Username must be at least 3 characters long.', 'error')
            return render_template('register.html')
        
        if len(password) < 6:
            flash('Password must be at least 6 characters long.', 'error')
            return render_template('register.html')
        
        if UserService.create_user(username, password, full_name):
            flash('Registration successful! You can now log in.', 'success')
            return redirect(url_for('login'))
        else:
            flash('Username already exists. Please choose a different one.', 'error')
    
    return render_template('register.html')

@app.route('/admin')
@admin_required
def admin_panel():
    """Admin panel for user management."""
    active_users = UserService.get_all_users(include_archived=False)
    archived_users = UserService.get_archived_users()
    return render_template('admin.html', users=active_users, archived_users=archived_users)

@app.route('/add_user', methods=['POST'])
@admin_required
def add_user():
    """Add a new user (admin only)."""
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()
    full_name = request.form.get('full_name', '').strip()
    role = request.form.get('role', 'user')
    
    # Input validation
    if not all([username, password, full_name]):
        flash('All fields are required.', 'error')
        return redirect(url_for('admin_panel'))
    
    if role not in ['user', 'admin']:
        flash('Invalid role selected.', 'error')
        return redirect(url_for('admin_panel'))
    
    if UserService.create_user(username, password, full_name, role):
        flash('User added successfully.', 'success')
    else:
        flash('Username already exists.', 'error')
    
    return redirect(url_for('admin_panel'))

@app.route('/archive_user/<int:user_id>', methods=['POST'])
@admin_required
def archive_user(user_id):
    """Archive a user (admin only)."""
    if UserService.archive_user(user_id):
        flash('User archived successfully.', 'success')
    else:
        flash('Error archiving user.', 'error')
    return redirect(url_for('admin_panel'))

@app.route('/restore_user/<int:user_id>', methods=['POST'])
@admin_required
def restore_user(user_id):
    """Restore an archived user (admin only)."""
    if UserService.restore_user(user_id):
        flash('User restored successfully.', 'success')
    else:
        flash('Error restoring user.', 'error')
    return redirect(url_for('admin_panel'))

@app.route('/update_user/<int:user_id>', methods=['POST'])
@admin_required
def update_user(user_id):
    """Update user role (admin only)."""
    role = request.form.get('role')
    if UserService.update_user_role(user_id, role):
        flash('User role updated successfully.', 'success')
    else:
        flash('Error updating user role.', 'error')
    return redirect(url_for('admin_panel'))

@app.route('/admin/archive_logs', methods=['POST'])
@admin_required
def manual_log_archive():
    """Manually archive old logs."""
    archived_count = DatabaseManager.archive_old_logs()
    if archived_count > 0:
        flash(f'Successfully archived {archived_count} old log entries.', 'success')
    else:
        flash('No old logs found to archive.', 'info')
    return redirect(url_for('admin_panel'))

# API Routes
@app.route('/api/logs/realtime')
@login_required
def realtime_logs():
    """Get recent logs for real-time updates."""
    logs = LogService.get_recent_logs()
    # Make sure is_recognized is an integer
    for l in logs:
        l['is_recognized'] = int(l['is_recognized'])
    return jsonify({'logs': logs})

@app.route('/api/debug/latest_logs')
@login_required
def debug_latest_logs():
    """Debug endpoint to see recent logs and identify duplicates"""
    try:
        with DatabaseManager.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT log_id, resident_id, name, timestamp, status, is_recognized
                FROM logs 
                ORDER BY log_id DESC 
                LIMIT 10
            """)
            logs = [dict(row) for row in cursor.fetchall()]
            
            # Also check for potential duplicates in the last 5 minutes
            cursor.execute("""
                SELECT resident_id, COUNT(*) as count
                FROM logs 
                WHERE timestamp >= datetime('now', '-5 minutes')
                GROUP BY resident_id
                HAVING COUNT(*) > 1
            """)
            duplicates = [dict(row) for row in cursor.fetchall()]
            
            return jsonify({
                'recent_logs': logs,
                'potential_duplicates': duplicates,
                'total_recent_logs': len(logs)
            })
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/summary')
@login_required
def summary():
    """Get dashboard summary statistics."""
    stats = LogService.get_summary_stats()
    return jsonify(stats)

@app.route('/api/analytics')
@login_required
def analytics_data():
    data = LogService.get_analytics_data()
    return jsonify(data)

@app.route('/analytics')
@login_required
def analytics():
    """Analytics dashboard page."""
    return render_template('analytics.html')

@app.route('/export_logs')
@login_required
def export_logs():
    """Export logs as CSV."""
    csv_data = LogService.export_logs_csv()
    if not csv_data:
        flash('Error exporting logs.', 'error')
        return redirect(url_for('index'))
    
    response = make_response(csv_data)
    response.headers['Content-Disposition'] = f'attachment; filename=logs_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'
    response.headers['Content-Type'] = 'text/csv'
    return response

@app.route('/api/debug/user_match', methods=['GET'])
@login_required
def debug_user_match():
    """Debug endpoint to check user matching with Hikvision data."""
    user_id = request.args.get('user_id')
    name = request.args.get('name', '')
    
    if not user_id:
        return jsonify({'error': 'user_id parameter required'}), 400
    
    result = {
        'input_user_id': user_id,
        'input_name': name,
        'normalized_user_id': HikvisionService.normalize_user_id(user_id),
        'matches': []
    }
    
    try:
        with DatabaseManager.get_connection() as conn:
            cursor = conn.cursor()
            
            # Check by user ID
            normalized_id = HikvisionService.normalize_user_id(user_id)
            cursor.execute(
                "SELECT user_id, username, full_name FROM users WHERE user_id = ? AND is_archived = 0", 
                (normalized_id,)
            )
            id_match = cursor.fetchone()
            if id_match:
                result['matches'].append({
                    'type': 'id_match',
                    'user': dict(id_match)
                })
            
            # Check by name (if provided)
            if name and name != 'Unknown':
                cursor.execute(
                    "SELECT user_id, username, full_name FROM users WHERE LOWER(full_name) = LOWER(?) AND is_archived = 0", 
                    (name.strip(),)
                )
                name_match = cursor.fetchone()
                if name_match:
                    result['matches'].append({
                        'type': 'name_match', 
                        'user': dict(name_match)
                    })
            
            # List all users for reference
            cursor.execute("SELECT user_id, username, full_name FROM users WHERE is_archived = 0 ORDER BY user_id")
            result['all_users'] = [dict(row) for row in cursor.fetchall()]
            
    except sqlite3.Error as e:
        result['error'] = str(e)
    
    return jsonify(result)

@app.route('/api/event_monitor')
@login_required
def event_monitor():
    """Real-time event monitoring page"""
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Hikvision Event Monitor</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 20px; }
            .log { background: #f5f5f5; padding: 10px; margin: 5px 0; border-left: 4px solid #007cba; }
            .error { border-left-color: #dc3232; }
            .success { border-left-color: #46b450; }
        </style>
    </head>
    <body>
        <h1>Hikvision Event Monitor</h1>
        <div id="logs"></div>
        
        <script>
            function updateLogs() {
                fetch('/api/debug/latest_logs')
                    .then(r => r.json())
                    .then(data => {
                        const logsDiv = document.getElementById('logs');
                        let html = '<h3>Recent Logs (' + data.recent_logs.length + ')</h3>';
                        
                        data.recent_logs.forEach(log => {
                            html += `<div class="log">
                                <strong>${log.name}</strong> (${log.resident_id}) - 
                                ${log.status} at ${log.timestamp} - 
                                ${log.is_recognized ? 'Resident' : 'Visitor'}
                            </div>`;
                        });
                        
                        if (data.potential_duplicates && data.potential_duplicates.length > 0) {
                            html += '<h3 style="color: red;">Potential Duplicates</h3>';
                            data.potential_duplicates.forEach(dup => {
                                html += `<div class="log error">
                                    ${dup.resident_id} - ${dup.count} entries in last 5 minutes
                                </div>`;
                            });
                        }
                        
                        logsDiv.innerHTML = html;
                    });
            }
            
            // Update every 2 seconds
            setInterval(updateLogs, 2000);
            updateLogs();
        </script>
    </body>
    </html>
    """

@app.route('/api/analyze_events', methods=['GET', 'POST'])
def analyze_events():
    """Endpoint to analyze Hikvision event structure"""
    try:
        # Log the raw request
        logger.info("=== HIKVISION EVENT ANALYSIS ===")
        logger.info(f"Method: {request.method}")
        logger.info(f"Content-Type: {request.content_type}")
        logger.info(f"Headers: {dict(request.headers)}")
        
        result = {
            'method': request.method,
            'content_type': request.content_type,
            'headers': dict(request.headers)
        }
        
        if request.method == 'POST':
            if request.content_type and 'multipart/form-data' in request.content_type:
                result['form_keys'] = list(request.form.keys())
                if 'event_log' in request.form:
                    event_data = request.form['event_log']
                    result['event_log_content'] = event_data
                    try:
                        parsed = json.loads(event_data)
                        result['parsed_json'] = parsed
                    except json.JSONDecodeError as e:
                        result['json_error'] = str(e)
            else:
                raw_data = request.get_data(as_text=True)
                result['raw_data'] = raw_data
                try:
                    parsed = json.loads(raw_data)
                    result['parsed_json'] = parsed
                except json.JSONDecodeError as e:
                    result['json_error'] = str(e)
        else:
            result['message'] = 'Send a POST request with Hikvision event data to analyze'
            
        logger.info(f"Analysis result: {json.dumps(result, indent=2)}")
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"Event analysis error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/debug/camera_data', methods=['POST'])
def debug_camera_data():
    logger.info("=== DEBUG: Raw camera data ===")
    logger.info(f"Content-Type: {request.content_type}")
    logger.info(f"Form data: {dict(request.form)}")
    logger.info(f"JSON data: {request.get_json()}")
    logger.info(f"Raw data: {request.get_data(as_text=True)}")
    return jsonify({'status': 'debug_logged'})

@app.route('/api/enhanced_summary')
@login_required
def enhanced_summary():
    """Get enhanced dashboard summary statistics."""
    stats = LogService.get_enhanced_summary_stats()
    return jsonify(stats)

# Manual log cleanup route (instead of automated scheduling)
@app.route('/admin/cleanup_logs', methods=['POST'])
@admin_required
def manual_log_cleanup():
    """Manually clean up old logs (admin only)."""
    try:
        days_to_keep = int(request.form.get('days', 30))
        
        with DatabaseManager.get_connection() as conn:
            cursor = conn.cursor()
            
            # Count logs to be deleted
            cursor.execute('''
                SELECT COUNT(*) as count_to_delete
                FROM logs
                WHERE date(timestamp) <= date('now', '-{} days')
            '''.format(days_to_keep))
            
            count_result = cursor.fetchone()
            logs_to_delete = count_result['count_to_delete'] if count_result else 0
            
            if logs_to_delete > 0:
                # Delete old logs
                cursor.execute('''
                    DELETE FROM logs
                    WHERE date(timestamp) <= date('now', '-{} days')
                '''.format(days_to_keep))
                
                flash(f'Successfully cleaned up {logs_to_delete} old log entries.', 'success')
            else:
                flash('No old logs found to clean up.', 'info')
                
    except Exception as e:
        logger.error(f"Manual log cleanup failed: {str(e)}")
        flash('Error during log cleanup. Please try again.', 'error')
    
    return redirect(url_for('admin_panel'))

@app.route('/visitor_cards')
def visitor_cards_page():
    return render_template('visitor_cards.html')

@app.route('/visitor_history')
def visitor_history_page():
    return render_template('visitor_history.html')



@app.route('/api/visitor_cards', methods=['GET'])
def get_visitor_cards():
    conn = sqlite3.connect('database.db', timeout=5)
    c = conn.cursor()
    c.execute("SELECT id, card_no, display_name, resident_name, street_name, house_number, is_assigned, timestamp FROM visitor_cards")
    rows = c.fetchall()
    conn.close()

    cards = [
        {
            'id': row[0],
            'card_no': row[1],  # This is the actual ID from camera (like 1189002165)
            'display_name': row[2],  # This is the formatted name like "Card_01"
            'resident_name': row[3],
            'street_name': row[4],
            'house_number': row[5],
            'is_assigned': row[6],
            'timestamp': row[7],
            'status': 'Assigned' if row[6] else 'Available'
        }
        for row in rows
    ]
    return jsonify(cards)

@app.route('/api/visitor_cards', methods=['POST'])
def add_visitor_card():
    data = request.get_json()
    card_no = data.get("card_no")
    display_name = data.get("display_name", "")

    if not card_no:
        return jsonify({"status": "error", "message": "Card number is required."}), 400

    # Generate display name if not provided (Card_01, Card_02, etc.)
    if not display_name:
        conn = sqlite3.connect("database.db", timeout=5)
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM visitor_cards")
        count = c.fetchone()[0]
        conn.close()
        display_name = f"Card_{count+1:02d}"

    timestamp = datetime.now().strftime("%m/%d/%Y, %I:%M:%S %p")

    conn = sqlite3.connect("database.db", timeout=5)
    c = conn.cursor()
    c.execute("""
        INSERT INTO visitor_cards (card_no, display_name, resident_name, street_name, house_number, is_assigned, timestamp)
        VALUES (?, ?, NULL, NULL, NULL, 0, ?)
    """, (card_no, display_name, timestamp))
    conn.commit()
    conn.close()

    return jsonify({"status": "success", "message": "New visitor card added!"})

@app.route("/api/visitor_cards/<int:card_id>/assign", methods=["POST"])
def assign_visitor_card(card_id):
    data = request.get_json()
    resident_name = data.get("resident_name")
    street_name = data.get("street_name")
    house_number = data.get("house_number")
    timestamp = datetime.now().strftime("%m/%d/%Y, %I:%M:%S %p")

    if not resident_name or not street_name or not house_number:
        return jsonify({"status": "error", "message": "All visitor details are required."}), 400

    conn = sqlite3.connect("database.db", timeout=5)
    c = conn.cursor()

    # Update card as assigned
    c.execute("""
        UPDATE visitor_cards
        SET resident_name=?, street_name=?, house_number=?, is_assigned=1, timestamp=?
        WHERE id=?
    """, (resident_name, street_name, house_number, timestamp, card_id))

    # Log assignment in history
    c.execute("""
        INSERT INTO visitor_card_history 
        (card_id, card_number, resident_name, street_name, house_number, assigned_time)
        SELECT id, card_no, ?, ?, ?, ?
        FROM visitor_cards
        WHERE id=?
    """, (resident_name, street_name, house_number, timestamp, card_id))


    conn.commit()
    conn.close()

    return jsonify({"status": "success", "message": "Visitor assigned successfully!"})


@app.route("/api/visitor_cards/<int:card_id>/return", methods=["POST"])
def return_visitor_card(card_id):
    conn = sqlite3.connect("database.db", timeout=5)
    c = conn.cursor()
    timestamp = datetime.now().strftime("%m/%d/%Y, %I:%M:%S %p")

    # Get current card info before resetting
    c.execute("""
        SELECT card_no, display_name, resident_name, street_name, house_number
        FROM visitor_cards WHERE id=?
    """, (card_id,))
    card = c.fetchone()

    if not card:
        conn.close()
        return jsonify({"status": "error", "message": "Card not found."}), 404

    card_no, display_name, resident_name, street_name, house_number = card

    # Update the card table to make it reusable
    c.execute("""
        UPDATE visitor_cards
        SET resident_name=NULL, street_name=NULL, house_number=NULL, is_assigned=0, timestamp=?
        WHERE id=?
    """, (timestamp, card_id))

    # Update return time in history
    c.execute("""
        UPDATE visitor_card_history
        SET returned_time=?
        WHERE card_id=? AND returned_time IS NULL
    """, (timestamp, card_id))

    conn.commit()
    conn.close()

    return jsonify({"status": "success", "message": "Visitor card returned and history logged!"})


@app.route("/api/visitor_history")
def visitor_history():
    conn = sqlite3.connect("database.db", timeout=5)
    c = conn.cursor()
    c.execute("""
        SELECT card_number, resident_name, street_name, house_number, assigned_time, returned_time
        FROM visitor_card_history ORDER BY id DESC
    """)
    rows = c.fetchall()
    conn.close()

    data = [
        {
            "card_number": r[0],
            "resident_name": r[1],
            "street_name": r[2],
            "house_number": r[3],
            "assigned_time": r[4],
            "returned_time": r[5]
        }
        for r in rows
    ]
    return jsonify(data)


@app.route('/api/visitor_cards/<int:id>', methods=['DELETE'])
def delete_visitor_card(id):
    conn = sqlite3.connect('database.db', timeout=5)
    c = conn.cursor()
    c.execute("DELETE FROM visitor_cards WHERE id=?", (id,))
    conn.commit()
    conn.close()
    return jsonify({'status': 'success', 'message': 'Visitor card deleted successfully.'})


class HikvisionService:
    """Service class for Hikvision-specific operations with enhanced debugging."""
    
    @staticmethod
    def normalize_user_id(user_id):
        """Normalize user ID for consistent matching."""
        if user_id is None:
            return None
        # Convert to string and strip whitespace
        normalized = str(user_id).strip()
        # Try to convert to integer if it's a numeric string
        try:
            return str(int(normalized))
        except (ValueError, TypeError):
            return normalized
    
    @staticmethod
    def determine_user_status(resident_id, original_name):
        """
        Determine if user is recognized and get proper name.
        Returns tuple: (name, is_recognized)
        """
        logger.info(f"Determining user status for ID='{resident_id}', Name='{original_name}'")
        
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                
                # Normalize the resident ID
                normalized_id = HikvisionService.normalize_user_id(resident_id)
                
                # Strategy 1: Match by user_id (assuming your users table user_id corresponds to camera employee ID)
                cursor.execute(
                    "SELECT user_id, username, full_name FROM users WHERE user_id = ? AND is_archived = 0", 
                    (normalized_id,)
                )
                user = cursor.fetchone()
                if user:
                    logger.info(f"Found user by ID match: {dict(user)}")
                    return user['full_name'], 1
                
                # Strategy 2: Match by full_name if original_name is not 'Unknown'
                if original_name and original_name.strip() and original_name.lower() != 'unknown':
                    # Exact match (case insensitive)
                    cursor.execute(
                        "SELECT user_id, username, full_name FROM users WHERE LOWER(full_name) = LOWER(?) AND is_archived = 0", 
                        (original_name.strip(),)
                    )
                    user = cursor.fetchone()
                    if user:
                        logger.info(f"Found user by exact name match: {dict(user)}")
                        return user['full_name'], 1
                    
                    # Partial match
                    cursor.execute(
                        "SELECT user_id, username, full_name FROM users WHERE LOWER(full_name) LIKE LOWER(?) AND is_archived = 0", 
                        (f"%{original_name.strip()}%",)
                    )
                    user = cursor.fetchone()
                    if user:
                        logger.info(f"Found user by partial name match: {dict(user)}")
                        return user['full_name'], 1
                
                # Strategy 3: If we have a valid name from camera but no DB match, use camera name as visitor
                if original_name and original_name.strip() and original_name.lower() != 'unknown':
                    logger.info(f"Using camera name as unrecognized visitor: {original_name}")
                    return original_name, 0
                
                # No match found - this is an unrecognized person
                logger.info(f"No match found for ID={normalized_id}, treating as unrecognized")
                return 'Unknown Visitor', 0
                
        except sqlite3.Error as e:
            logger.error(f"Database error in determine_user_status: {str(e)}")
            return 'Unknown', 0
        
    @staticmethod
    def get_resident_name(employee_no):
        """Get resident name from database by employee number"""
        try:
            with DatabaseManager.get_connection() as conn:
                cursor = conn.cursor()
                normalized_id = HikvisionService.normalize_user_id(employee_no)
            
            # Try to find user by ID
                cursor.execute(
                "SELECT full_name FROM users WHERE user_id = ? AND is_archived = 0", 
                (normalized_id,)
                )
                user = cursor.fetchone()
                if user:
                    return user['full_name']
            
                    return None
        except sqlite3.Error as e:
            logger.error(f"Error looking up resident name: {str(e)}")
            return None    
    
    @staticmethod
    def parse_hikvision_data(request_data):
        """Parse incoming Hikvision data with comprehensive logging."""
        try:
            logger.info(f"Request content-type: {request_data.content_type}")
            logger.info(f"Request method: {request_data.method}")
            
            # Log all form data for debugging
            if request_data.form:
                logger.info("Form data received:")
                for key, value in request_data.form.items():
                    logger.info(f"  {key}: {value}")
            
            # Log raw data for debugging
            raw_data = request_data.get_data(as_text=True)
            if raw_data.strip():
                logger.info(f"Raw request data: {raw_data}")
            
            if request_data.content_type and 'multipart/form-data' in request_data.content_type:
                if 'event_log' in request_data.form:
                    event_data = request_data.form['event_log']
                    logger.info(f"event_log content: {event_data}")
                    return json.loads(event_data)
                else:
                    logger.warning("No event_log found in form data. Available keys:")
                    for key in request_data.form.keys():
                        logger.warning(f"  - {key}")
                    return None
            elif request_data.is_json:
                json_data = request_data.get_json()
                logger.info(f"JSON data: {json.dumps(json_data, indent=2)}")
                return json_data
            else:
                # Try to parse as JSON directly
                if raw_data.strip():
                    try:
                        return json.loads(raw_data)
                    except json.JSONDecodeError:
                        logger.warning("Could not parse raw data as JSON")
                        return None
                return None
                
        except (json.JSONDecodeError, ValueError) as e:
            logger.error(f"Error parsing Hikvision data: {str(e)}")
            return None
    
    @staticmethod
    def extract_user_info(hikvision_data):
        """Extract user information from Hikvision data with multiple fallbacks."""
        access_event = hikvision_data.get('AccessControllerEvent', {})
        
        # Try multiple possible fields for user ID
        user_id = (
            access_event.get('employeeNoString') or
            access_event.get('UserID') or
            access_event.get('userID') or
            access_event.get('employeeNo') or
            str(access_event.get('serialNo', '')) or
            None
        )
        
        # Try multiple possible fields for name
        name = (
            access_event.get('name') or
            access_event.get('Name') or
            access_event.get('userName') or
            'Unknown'
        )
        
        # Log all available fields for debugging
        logger.info("Available AccessControllerEvent fields:")
        for key, value in access_event.items():
            logger.info(f"  {key}: {value} (type: {type(value).__name__})")
        
        return user_id, name
    
    @staticmethod
    def fix_hikvision_timestamp(timestamp):
        """Fix Hikvision's problematic timestamp format."""
        if not timestamp:
            return datetime.now().isoformat()
        
        # Hikvision sometimes sends 1970 dates - replace with current time
        if '1970-01-01' in timestamp:
            logger.warning(f"Fixed invalid Hikvision timestamp: {timestamp}")
            return datetime.now().isoformat()
        
        # Handle timezone offsets properly
        try:
            # Try to parse and reformat the timestamp
            dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            return dt.isoformat()
        except (ValueError, TypeError):
            logger.warning(f"Could not parse timestamp: {timestamp}, using current time")
            return datetime.now().isoformat()
        
# Add this class to handle Hikvision-specific data formats
class HikvisionDataParser:
    """Parser for Hikvision-specific data formats."""
    
    @staticmethod
    def parse_event_data(raw_data):
        """
        Parse Hikvision event data which can come in different formats:
        - JSON in multipart/form-data
        - Raw JSON
        - XML (less common in newer devices)
        """
        try:
            # Try multipart form data first
            if request.content_type and 'multipart/form-data' in request.content_type:
                if 'event_log' in request.form:
                    return json.loads(request.form['event_log'])
            
            # Try raw JSON
            if request.is_json:
                return request.get_json()
                
            # Try to parse as JSON string
            try:
                return json.loads(raw_data)
            except:
                pass
                
            return None
                
        except Exception as e:
            logger.error(f"Failed to parse Hikvision data: {str(e)}")
            return None


@app.route('/hikvision_logs', methods=['POST'])
def hikvision_logs():
    try:
        logger.info("=== NEW HIKVISION EVENT RECEIVED ===")

        # --- Parse incoming data ---
        if request.content_type and request.content_type.startswith('multipart/form-data'):
            raw_event = request.form.get('event_log')
            if not raw_event:
                return jsonify({'status': 'error', 'message': 'No event_log in form data'}), 400
            data = json.loads(raw_event)
        else:
            raw_data = request.get_data(as_text=True)
            data = json.loads(raw_data) if raw_data.strip() else {}

        access_event = data.get('AccessControllerEvent', {})
        raw_resident_id = (access_event.get('employeeNoString') or "").strip()
        card_no = (access_event.get('cardNo') or access_event.get('cardNumber') or "").strip()
        verify_mode = (access_event.get('currentVerifyMode') or "").strip().lower()
        original_name = (access_event.get('name') or "Unknown").strip()
        timestamp = access_event.get('dateTime') or datetime.now().isoformat()

        logger.info(f"EVENT -> ID={raw_resident_id}, Card={card_no}, Mode={verify_mode}, Name={original_name}")

        # --- Early filters for invalid or noise events ---
        if verify_mode in ("invalid", "dooropen", "remote", "unknown") or (not raw_resident_id and not card_no):
            logger.info("🚫 Ignored noise event (invalid mode or empty data)")
            return jsonify({'status': 'ignored_noise'})

        # --- Deduplication & suppression of back-to-back echoes ---
        if not hasattr(app, 'recent_events'):
            app.recent_events = {}

        now = time.time()
        event_key = f"{raw_resident_id}_{card_no}_{verify_mode}"
        last_time = app.recent_events.get(event_key)

        # Ignore repeat within 3 s (same scan)
        if last_time and now - last_time < 3:
            logger.info(f"⚠️ Ignored duplicate within 3 s for {event_key}")
            return jsonify({'status': 'ignored_duplicate'})

        # Ignore any new "invalid/empty" events within 2 s of a valid one
        if hasattr(app, 'last_valid_event_time') and now - app.last_valid_event_time < 2 and (not raw_resident_id and not card_no):
            logger.info("⚠️ Ignored trailing door signal / phantom visitor event")
            return jsonify({'status': 'ignored_trailing_signal'})

        app.recent_events[event_key] = now
        app.recent_events = {k: v for k, v in app.recent_events.items() if now - v < 10}

        # --- Determine Resident or Visitor ---
        is_recognized = 0
        resident_id = ""
        name = ""

        # 1️⃣ Resident (recognized face)
        if raw_resident_id:
            resident_name = HikvisionService.get_resident_name(raw_resident_id)
            if resident_name:
                is_recognized = 1
                resident_id = HikvisionService.normalize_user_id(raw_resident_id)
                name = resident_name
                logger.info(f"Classified as RESIDENT: {name} ({resident_id})")

            # 🟡 If not a registered resident but has card, treat it as visitor card
            elif card_no:
                is_recognized = 0
                resident_id = f"visitor_card_{card_no}"

                conn = sqlite3.connect(DB_PATH)
                cursor = conn.cursor()
                cursor.execute("""
                               SELECT COALESCE(display_name, card_no)
                               FROM visitor_cards
                               WHERE card_no = ?
                """, (card_no,))
                result = cursor.fetchone()

                if result:
                    name = result[0] or f"Visitor Card {card_no}"
                    logger.info(f"Classified as REGISTERED VISITOR CARD: {name} ({resident_id})")
                else:
                    name = f"Visitor Card ({card_no})"
                    cursor.execute(
                        "INSERT OR IGNORE INTO visitor_cards (card_no, resident_name) VALUES (?, ?)",
                        (card_no, name)
                    )
                    conn.commit()
                    logger.info(f"Auto-registered NEW VISITOR CARD: {name} ({resident_id})")

                conn.close()

            else:
                # No card and not a known resident → unknown visitor
                is_recognized = 0
                name = "Unknown Face"
                resident_id = f"visitor_{int(now)}"
                logger.info("Unregistered face detected — treated as visitor")


        # In the hikvision_logs endpoint, update the card recognition section:

        elif card_no:
            # Recognize visitor cards consistently
            is_recognized = 0
            resident_id = f"visitor_card_{card_no}"  # same every time

            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute("SELECT display_name, resident_name FROM visitor_cards WHERE card_no = ?", (card_no,))
            result = cursor.fetchone()

            if result:
                display_name, assigned_name = result
                # Use assigned visitor name if available, otherwise use display name
                name = assigned_name or display_name or f"Card {card_no}"
                logger.info(f"Classified as REGISTERED VISITOR CARD: {name} ({resident_id})")
            else:
                # Auto-register unknown cards
                cursor.execute("SELECT COUNT(*) FROM visitor_cards")
                count = cursor.fetchone()[0]
                display_name = f"Card_{count+1:02d}"
                name = display_name
                
                cursor.execute(
                    "INSERT INTO visitor_cards (card_no, display_name, resident_name) VALUES (?, ?, ?)",
                    (card_no, display_name, None)
                )
                logger.info(f"Auto-registered NEW VISITOR CARD: {name} ({resident_id})")

            conn.commit()
            conn.close()


        # --- Log Entry ---
        current_status = LogService.get_last_status(resident_id)
        new_status = 'Exit' if current_status == 'Enter' else 'Enter'

        LogService.create_log_entry(resident_id, name, timestamp, new_status, is_recognized)
        LogService.update_last_status(resident_id, new_status, timestamp)

        app.last_valid_event_time = now  # remember for noise suppression

        logger.info(f"🟢 Logged {('resident' if is_recognized else 'visitor')} {name} ({card_no or raw_resident_id or 'no_id'}) -> {new_status}")

        return jsonify({
            'status': 'success',
            'resident_id': resident_id,
            'name': name,
            'in_out_status': new_status,
            'card_number': card_no,
            'type': 'resident' if is_recognized else 'visitor'
        })

    except Exception as e:
        logger.error(f"Error processing Hikvision log: {e}", exc_info=True)
        return jsonify({'status': 'error', 'message': str(e)}), 500




def initialize_database():
    """Create all necessary tables and default data."""
    logger.info("Initializing database...")
    DatabaseManager.init_database()  # Your original init function
    DatabaseManager.create_enhanced_tables() # The new tables
    logger.info("Database initialization complete.")


# Application initialization
if __name__ == '__main__':
    with app.app_context():
        initialize_database() # Call the function here

    app.run(
        host=os.environ.get('FLASK_HOST', '0.0.0.0'),
        port=int(os.environ.get('FLASK_PORT', 5000)),
        debug=os.environ.get('FLASK_ENV') == 'development'
    )