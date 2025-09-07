from flask import Blueprint, jsonify, request
from src.models.url_check import UrlCheck, Blacklist, Whitelist, db
from src.services.url_detector_simple import UrlDetector
import json
from datetime import datetime

url_check_bp = Blueprint('url_check', __name__)
detector = UrlDetector()

@url_check_bp.route('/check', methods=['POST'])
def check_url():
    """
    Check if a URL is safe, suspicious, or malicious
    """
    try:
        data = request.json
        if not data or 'url' not in data:
            return jsonify({'error': 'URL is required'}), 400
        
        url = data['url'].strip()
        if not url:
            return jsonify({'error': 'URL cannot be empty'}), 400
        
        # Get client information for logging
        client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.remote_addr)
        user_agent = request.headers.get('User-Agent', '')
        
        # Check blacklist first
        blacklist_result = check_blacklist(url)
        if blacklist_result:
            result = {
                'result': 'malicious',
                'risk_score': 1.0,
                'reasons': ['Domain is in blacklist'],
                'url': url
            }
        else:
            # Check whitelist
            whitelist_result = check_whitelist(url)
            if whitelist_result:
                result = {
                    'result': 'safe',
                    'risk_score': 0.0,
                    'reasons': ['Domain is in whitelist'],
                    'url': url
                }
            else:
                # Perform URL analysis
                analysis = detector.analyze_url(url)
                result = {
                    'result': analysis['result'],
                    'risk_score': analysis['risk_score'],
                    'reasons': analysis['reasons'],
                    'url': url,
                    'analysis': analysis.get('analysis', {})
                }
        
        # Log the check to database
        url_check = UrlCheck(
            url=url,
            result=result['result'],
            risk_score=result['risk_score'],
            reasons=json.dumps(result['reasons']),
            ip_address=client_ip,
            user_agent=user_agent
        )
        db.session.add(url_check)
        db.session.commit()
        
        return jsonify(result)
        
    except Exception as e:
        return jsonify({'error': f'Internal server error: {str(e)}'}), 500

@url_check_bp.route('/history', methods=['GET'])
def get_check_history():
    """
    Get recent URL check history
    """
    try:
        limit = request.args.get('limit', 50, type=int)
        limit = min(limit, 100)  # Cap at 100
        
        checks = UrlCheck.query.order_by(UrlCheck.timestamp.desc()).limit(limit).all()
        return jsonify([check.to_dict() for check in checks])
        
    except Exception as e:
        return jsonify({'error': f'Internal server error: {str(e)}'}), 500

@url_check_bp.route('/stats', methods=['GET'])
def get_stats():
    """
    Get statistics about URL checks
    """
    try:
        total_checks = UrlCheck.query.count()
        safe_checks = UrlCheck.query.filter_by(result='safe').count()
        suspicious_checks = UrlCheck.query.filter_by(result='suspicious').count()
        malicious_checks = UrlCheck.query.filter_by(result='malicious').count()
        
        # Get recent checks (last 24 hours)
        from datetime import datetime, timedelta
        yesterday = datetime.utcnow() - timedelta(days=1)
        recent_checks = UrlCheck.query.filter(UrlCheck.timestamp >= yesterday).count()
        
        stats = {
            'total_checks': total_checks,
            'safe_checks': safe_checks,
            'suspicious_checks': suspicious_checks,
            'malicious_checks': malicious_checks,
            'recent_checks_24h': recent_checks,
            'safety_rate': round((safe_checks / total_checks * 100), 2) if total_checks > 0 else 0
        }
        
        return jsonify(stats)
        
    except Exception as e:
        return jsonify({'error': f'Internal server error: {str(e)}'}), 500

@url_check_bp.route('/blacklist', methods=['GET'])
def get_blacklist():
    """
    Get blacklisted domains
    """
    try:
        blacklist = Blacklist.query.filter_by(is_active=True).all()
        return jsonify([item.to_dict() for item in blacklist])
        
    except Exception as e:
        return jsonify({'error': f'Internal server error: {str(e)}'}), 500

@url_check_bp.route('/blacklist', methods=['POST'])
def add_to_blacklist():
    """
    Add domain to blacklist
    """
    try:
        data = request.json
        if not data or 'domain' not in data:
            return jsonify({'error': 'Domain is required'}), 400
        
        domain = data['domain'].strip().lower()
        reason = data.get('reason', 'Manually added')
        
        # Check if already exists
        existing = Blacklist.query.filter_by(domain=domain).first()
        if existing:
            existing.is_active = True
            existing.reason = reason
        else:
            blacklist_entry = Blacklist(domain=domain, reason=reason)
            db.session.add(blacklist_entry)
        
        db.session.commit()
        return jsonify({'message': 'Domain added to blacklist successfully'})
        
    except Exception as e:
        return jsonify({'error': f'Internal server error: {str(e)}'}), 500

@url_check_bp.route('/whitelist', methods=['GET'])
def get_whitelist():
    """
    Get whitelisted domains
    """
    try:
        whitelist = Whitelist.query.filter_by(is_active=True).all()
        return jsonify([item.to_dict() for item in whitelist])
        
    except Exception as e:
        return jsonify({'error': f'Internal server error: {str(e)}'}), 500

@url_check_bp.route('/whitelist', methods=['POST'])
def add_to_whitelist():
    """
    Add domain to whitelist
    """
    try:
        data = request.json
        if not data or 'domain' not in data:
            return jsonify({'error': 'Domain is required'}), 400
        
        domain = data['domain'].strip().lower()
        reason = data.get('reason', 'Manually added')
        
        # Check if already exists
        existing = Whitelist.query.filter_by(domain=domain).first()
        if existing:
            existing.is_active = True
            existing.reason = reason
        else:
            whitelist_entry = Whitelist(domain=domain, reason=reason)
            db.session.add(whitelist_entry)
        
        db.session.commit()
        return jsonify({'message': 'Domain added to whitelist successfully'})
        
    except Exception as e:
        return jsonify({'error': f'Internal server error: {str(e)}'}), 500

def check_blacklist(url):
    """Helper function to check if URL domain is blacklisted"""
    try:
        from urllib.parse import urlparse
        domain = urlparse(url if url.startswith(('http://', 'https://')) else 'https://' + url).netloc.lower()
        return Blacklist.query.filter_by(domain=domain, is_active=True).first()
    except:
        return None

def check_whitelist(url):
    """Helper function to check if URL domain is whitelisted"""
    try:
        from urllib.parse import urlparse
        domain = urlparse(url if url.startswith(('http://', 'https://')) else 'https://' + url).netloc.lower()
        return Whitelist.query.filter_by(domain=domain, is_active=True).first()
    except:
        return None

