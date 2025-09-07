import re
import urllib.parse
import socket
import ipaddress
from typing import Dict, List, Tuple
import tldextract

class UrlDetector:
    def __init__(self):
        # Suspicious TLDs
        self.suspicious_tlds = {
            ".tk", ".ml", ".ga", ".cf", ".ru", ".cn", ".cc", ".pw", ".top", ".click",
            ".download", ".stream", ".science", ".racing", ".review", ".faith",
            ".accountant", ".loan", ".win", ".cricket", ".date", ".party"
        }
        
        # Suspicious URL shorteners
        self.url_shorteners = {
            "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
            "adf.ly", "short.link", "tiny.cc", "lnkd.in", "rebrand.ly", "cutt.ly"
        }
        
        # Legitimate domains (whitelist)
        self.legitimate_domains = {
            "google.com", "facebook.com", "amazon.com", "microsoft.com", "apple.com",
            "twitter.com", "linkedin.com", "github.com", "stackoverflow.com",
            "wikipedia.org", "reddit.com", "youtube.com", "instagram.com"
        }
        
        # Suspicious keywords
        self.suspicious_keywords = [
            "login", "signin", "account", "verify", "secure", "update", "confirm",
            "suspended", "limited", "urgent", "immediate", "click", "winner",
            "prize", "free", "offer", "deal", "discount", "bonus"
        ]

    def analyze_url(self, url: str) -> Dict:
        """
        Analyze a URL and return detection results using rule-based detection only
        """
        try:
            # Normalize URL
            if not url.startswith(("http://", "https://")):
                url = "https://" + url
            
            parsed = urllib.parse.urlparse(url)
            domain = parsed.netloc.lower()
            path = parsed.path.lower()
            query = parsed.query.lower()
            
            # Extract domain components
            extracted = tldextract.extract(url)
            subdomain = extracted.subdomain
            domain_name = extracted.domain
            suffix = extracted.suffix
            
            reasons = []
            risk_score = 0.0
            
            # Rule-based checks
            risk_score, reasons = self._apply_rules(
                url, domain, path, query, subdomain, domain_name, suffix
            )
            
            # Determine result based on risk score
            if risk_score >= 0.7:
                result = "malicious"
            elif risk_score >= 0.3:
                result = "suspicious"
            else:
                result = "safe"
            
            return {
                "result": result,
                "risk_score": round(risk_score, 2),
                "reasons": reasons,
                "domain": domain,
                "analysis": {
                    "subdomain": subdomain,
                    "domain_name": domain_name,
                    "suffix": suffix,
                    "path": path,
                    "query": query
                }
            }
            
        except Exception as e:
            return {
                "result": "error",
                "risk_score": 0.0,
                "reasons": [f"Error analyzing URL: {str(e)}"],
                "domain": "",
                "analysis": {}
            }
    
    def _apply_rules(self, url: str, domain: str, path: str, query: str, 
                    subdomain: str, domain_name: str, suffix: str) -> Tuple[float, List[str]]:
        """
        Apply rule-based detection logic
        """
        reasons = []
        risk_score = 0.0
        
        # Check if domain is in whitelist
        if any(legit in domain for legit in self.legitimate_domains):
            return 0.0, ["Domain is in trusted whitelist"]
        
        # Check for IP address instead of domain
        if self._is_ip_address(domain):
            risk_score += 0.6
            reasons.append("Uses IP address instead of domain name")
        
        # Check for suspicious TLD
        if f".{suffix}" in self.suspicious_tlds:
            risk_score += 0.3
            reasons.append(f"Suspicious top-level domain: .{suffix}")
        
        # Check for URL shorteners
        if domain in self.url_shorteners:
            risk_score += 0.4
            reasons.append("Uses URL shortening service")
        
        # Check domain length
        if len(domain) > 50:
            risk_score += 0.2
            reasons.append("Unusually long domain name")
        
        # Check for excessive subdomains
        subdomain_count = len(subdomain.split(".")) if subdomain else 0
        if subdomain_count > 3:
            risk_score += 0.3
            reasons.append("Excessive number of subdomains")
        
        # Check for suspicious characters
        if "@" in url:
            risk_score += 0.5
            reasons.append("Contains @ symbol (potential redirect)")
        
        if "//" in path:
            risk_score += 0.3
            reasons.append("Contains double slashes in path")
        
        # Check for suspicious keywords
        suspicious_found = []
        for keyword in self.suspicious_keywords:
            if keyword in domain.lower() or keyword in path or keyword in query:
                suspicious_found.append(keyword)
        
        if suspicious_found:
            risk_score += min(0.4, len(suspicious_found) * 0.1)
            reasons.append(f"Contains suspicious keywords: {', '.join(suspicious_found)}")
        
        # Check for homograph attacks (basic)
        if self._has_suspicious_characters(domain):
            risk_score += 0.4
            reasons.append("Contains suspicious Unicode characters")
        
        # Check for excessive hyphens
        if domain.count("-") > 3:
            risk_score += 0.2
            reasons.append("Excessive hyphens in domain")
        
        # Check for numbers in domain (basic heuristic)
        if re.search(r"\d{3,}", domain_name):
            risk_score += 0.2
            reasons.append("Contains multiple consecutive numbers")
        
        # Check URL length
        if len(url) > 200:
            risk_score += 0.2
            reasons.append("Unusually long URL")
        
        # Check for suspicious file extensions
        suspicious_extensions = [".exe", ".scr", ".bat", ".com", ".pif", ".vbs"]
        if any(ext in path for ext in suspicious_extensions):
            risk_score += 0.7
            reasons.append("Links to potentially dangerous file type")
        
        # Ensure risk score doesn't exceed 1.0
        risk_score = min(risk_score, 1.0)
        
        if not reasons:
            reasons.append("No suspicious patterns detected")
        
        return risk_score, reasons
    
    def _is_ip_address(self, domain: str) -> bool:
        """Check if domain is an IP address"""
        try:
            # Remove port if present
            host = domain.split(":")[0]
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False
    
    def _has_suspicious_characters(self, domain: str) -> bool:
        """Check for suspicious Unicode characters that might indicate homograph attacks"""
        # Basic check for non-ASCII characters
        try:
            domain.encode("ascii")
            return False
        except UnicodeEncodeError:
            return True

