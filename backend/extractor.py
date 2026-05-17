import urllib.parse
import re
import ssl
import socket
import whois
import datetime
import requests

def extract_lexical_features(url):
    parsed_url = urllib.parse.urlparse(url)
    hostname = parsed_url.hostname if parsed_url.hostname else ''
    path = parsed_url.path if parsed_url.path else ''

    return {
        'url_length': len(url),
        'hostname_length': len(hostname),
        'path_length': len(path),
        'count_digits': sum(c.isdigit() for c in url),
        'count_special_chars': sum(1 for char in url if char in "!@#$%^&*()_+-=[]{}|;':\",./<>?"),
        'count_hyphens': url.count('-'),
        'count_dots': url.count('.'),
        'https': 1 if url.startswith('https') else 0,
        'contains_ip': 1 if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname) else 0,
        'contains_at': 1 if '@' in url else 0,
        'contains_double_slash': 1 if '//' in url[url.find('//')+2:] else 0
    }

def extract_network_features(url):
    features = {
        'ssl_valid': 0,
        'ssl_age_days': 0,
        'domain_age_days': 0,
        'is_live': 0,
        'redirects': 0
    }
    
    parsed_url = urllib.parse.urlparse(url)
    hostname = parsed_url.hostname
    
    if not hostname:
        return features
        
    # Check if live and redirects
    try:
        req = requests.get(url if url.startswith('http') else 'http://' + url, timeout=3, allow_redirects=True)
        features['is_live'] = 1 if req.status_code < 400 else 0
        features['redirects'] = len(req.history)
    except Exception:
        pass

    # SSL Features
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as s:
            s.settimeout(3.0)
            s.connect((hostname, 443))
            cert = s.getpeercert()
            
            not_before = ssl.cert_time_to_seconds(cert['notBefore'])
            not_after = ssl.cert_time_to_seconds(cert['notAfter'])
            
            # Valid if current time is within window
            now = datetime.datetime.now().timestamp()
            if not_before <= now <= not_after:
                features['ssl_valid'] = 1
                
            features['ssl_age_days'] = int((now - not_before) / 86400)
    except Exception:
        pass
        
    # WHOIS Features
    try:
        w = whois.whois(hostname)
        creation_date = w.creation_date
        if type(creation_date) is list:
            creation_date = creation_date[0]
            
        if creation_date:
            age = (datetime.datetime.now() - creation_date).days
            features['domain_age_days'] = age if age > 0 else 0
    except Exception:
        pass
        
    return features

def extract_all_features(url):
    lexical = extract_lexical_features(url)
    network = extract_network_features(url)
    
    # Merge dictionaries
    return {**lexical, **network}

def calculate_risk_score(features):
    score = 0
    reasons = []
    
    if features['contains_ip'] == 1:
        score += 40
        reasons.append("IP address used instead of domain name")
        
    if features['https'] == 0:
        score += 20
        reasons.append("Connection is not secure (HTTP)")
        
    if features['ssl_valid'] == 0:
        score += 30
        reasons.append("SSL certificate is missing or invalid")
        
    if features['domain_age_days'] < 30 and features['domain_age_days'] > 0:
        score += 25
        reasons.append(f"Domain is very new ({features['domain_age_days']} days old)")
        
    if features['count_special_chars'] > 15:
        score += 10
        reasons.append("Unusually high number of special characters in URL")
        
    if features['count_hyphens'] > 3:
        score += 10
        reasons.append("Multiple hyphens in URL (often used to fake legitimate domains)")
        
    if features['url_length'] > 75:
        score += 10
        reasons.append("URL is suspiciously long")
        
    # Cap score at 100
    final_score = min(score, 100)
    
    if final_score < 30:
        risk_level = "Safe"
    elif final_score < 60:
        risk_level = "Suspicious"
    else:
        risk_level = "Phishing"
        
    return {
        "score": final_score,
        "level": risk_level,
        "reasons": reasons
    }
