"""
Flask extension instances for MailForensic AI backend.

Provides shared extension instances including Flask-SocketIO for real-time updates.
"""

from flask_socketio import SocketIO

socketio = SocketIO(cors_allowed_origins="*")
