import json
import os
import time
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from flask import Flask, render_template, jsonify, request, Response, stream_with_context
from flask_socketio import SocketIO, emit
import threading
import requests

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-here-change-this'
socketio = SocketIO(app, cors_allowed_origins="*")

# Configuration
LOG_FILE = os.environ.get('OPENCANARY_LOG', '/var/tmp/opencanary.log')
EVENTS_PER_PAGE = 6000

# In-memory storage (for demo - use database in production)
events = []
attack_stats = {
    'total_attacks': 0,
    'unique_ips': set(),
    'services': Counter(),
    'top_passwords': Counter(),
    'top_usernames': Counter(),
    'hourly_attacks': defaultdict(int),
    'recent_events': []
}

# Keep track of last read position
last_position = 0

def load_existing_events():
    """Load existing events from log file on startup"""
    global last_position
    try:
        if os.path.exists(LOG_FILE):
            with open(LOG_FILE, 'r') as f:
                # Go to end of file
                f.seek(0, 2)
                last_position = f.tell()
                
                # Go back and read last 100 events
                f.seek(0, 0)
                lines = f.readlines()
                for line in lines[-10000:]:
                    try:
                        event = json.loads(line.strip())
                        process_event(event)
                    except:
                        pass
    except Exception as e:
        print(f"Error loading existing events: {e}")

def process_event(event):
    """Process and store an event"""
    global events, attack_stats
    
    # Extract useful information
    event_data = {
        'timestamp': event.get('local_time', datetime.now().isoformat()),
        'src_ip': event.get('src_host', 'Unknown'),
        'dst_port': event.get('dst_port', 'Unknown'),
        'service': get_service_name(event.get('dst_port')),
        'logtype': event.get('logtype', 'Unknown'),
        'username': None,
        'password': None,
        'data': event.get('logdata', {})
    }
    
    # Extract credentials if present
    logdata = event.get('logdata', {})
    if 'USERNAME' in logdata:
        event_data['username'] = logdata['USERNAME']
        attack_stats['top_usernames'][logdata['USERNAME']] += 1
    if 'PASSWORD' in logdata:
        event_data['password'] = logdata['PASSWORD']
        attack_stats['top_passwords'][logdata['PASSWORD']] += 1
    
    # Update stats
    attack_stats['total_attacks'] += 1
    attack_stats['unique_ips'].add(event_data['src_ip'])
    attack_stats['services'][event_data['service']] += 1
    
    # Hourly tracking
    try:
        hour = datetime.fromisoformat(event_data['timestamp'].replace('Z', '+00:00')).hour
        attack_stats['hourly_attacks'][hour] += 1
    except:
        pass
    
    # Store event (keep last 1000)
    events.insert(0, event_data)
    if len(events) > 1000:
        events = events[:1000]
    
    # Emit to connected clients via WebSocket
    socketio.emit('new_event', event_data)
    socketio.emit('stats_update', get_stats())

def get_service_name(port):
    """Map port to service name"""
    services = {
        21: 'FTP',
        22: 'SSH',
        23: 'Telnet',
        25: 'SMTP',
        80: 'HTTP',
        110: 'POP3',
        143: 'IMAP',
        443: 'HTTPS',
        3306: 'MySQL',
        3389: 'RDP',
        5432: 'PostgreSQL',
        5900: 'VNC',
        8080: 'HTTP-Proxy'
    }
    return services.get(int(port) if port else 0, f'Port {port}')

def get_stats():
    """Get current statistics"""
    return {
        'total_attacks': attack_stats['total_attacks'],
        'unique_ips': len(attack_stats['unique_ips']),
        'total_events': len(events),
        'services': dict(attack_stats['services'].most_common(10)),
        'top_passwords': dict(attack_stats['top_passwords'].most_common(10)),
        'top_usernames': dict(attack_stats['top_usernames'].most_common(10)),
        'hourly_attacks': dict(attack_stats['hourly_attacks'])
    }

def tail_log():
    """Tail the OpenCanary log file in real-time"""
    global last_position
    
    while True:
        try:
            if os.path.exists(LOG_FILE):
                with open(LOG_FILE, 'r') as f:
                    f.seek(last_position)
                    lines = f.readlines()
                    last_position = f.tell()
                    
                    for line in lines:
                        try:
                            event = json.loads(line.strip())
                            process_event(event)
                        except json.JSONDecodeError:
                            continue
                        except Exception as e:
                            print(f"Error processing event: {e}")
            
            time.sleep(1)  # Check every second
        except Exception as e:
            print(f"Error tailing log: {e}")
            time.sleep(5)

# Routes
@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('dashboard.html')

@app.route('/api/events')
def get_events():
    """API endpoint to get events"""
    limit = int(request.args.get('limit', EVENTS_PER_PAGE))
    return jsonify(events[:limit])

@app.route('/api/stats')
def get_stats_api():
    """API endpoint to get statistics"""
    return jsonify(get_stats())

@app.route('/api/event-stream')
def event_stream():
    """Server-Sent Events for real-time updates"""
    def generate():
        last_event_count = len(events)
        while True:
            if len(events) > last_event_count:
                # Send new events
                new_events = events[:len(events) - last_event_count]
                last_event_count = len(events)
                yield f"data: {json.dumps({'events': new_events, 'stats': get_stats()})}\n\n"
            time.sleep(0.5)
    
    return Response(stream_with_context(generate()), mimetype="text/event-stream")

@app.route('/api/export')
def export_events():
    """Export all events as JSON"""
    return jsonify(events)

# Start background thread for log tailing
threading.Thread(target=tail_log, daemon=True).start()

if __name__ == '__main__':
    # Load existing events
    load_existing_events()
    print(f"OpenCanary Dashboard started!")
    print(f"Log file: {LOG_FILE}")
    print(f"Events loaded: {len(events)}")
    print(f"Access dashboard at: http://localhost:5000")
    socketio.run(app, host='0.0.0.0', port=5000, debug=False)
