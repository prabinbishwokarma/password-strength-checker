#!/usr/bin/env python3
"""
Advanced Password Strength Checker
Analyzes password security with multiple criteria and breach detection

Features:
- Strength analysis (length, complexity, patterns)
- Common password detection
- Crack time estimation
- Have I Been Pwned breach check
- Pattern detection (sequential, repeated)
- Detailed security recommendations

Author: Prabin Bishwokarma
GitHub: github.com/prabinbishwokarma
Version: 3.0
Date: February 2026
"""

import re
import math
import hashlib
import string
from colorama import Fore, Style, init
import requests
import os

# Initialize colorama for colored terminal output
init(autoreset=True)


class PasswordStrengthChecker:
    """Advanced password strength analyzer with breach detection"""
    
    def __init__(self):
        self.common_passwords = self.load_common_passwords()
        self.min_length = 8
        self.recommended_length = 12
        
    def load_common_passwords(self):
        """Load common passwords from file"""
        try:
            script_dir = os.path.dirname(os.path.abspath(__file__))
            file_path = os.path.join(script_dir, 'common_passwords.txt')
            
            with open(file_path, 'r') as f:
                return set(line.strip().lower() for line in f if line.strip())
        except FileNotFoundError:
            print(f"{Fore.YELLOW}[!] common_passwords.txt not found. Skipping common password check.")
            return set()
    
    def analyze_password(self, password):
        """
        Main analysis function - performs comprehensive password check
        Returns dict with all analysis results
        """
        results = {
            'password': password,
            'length': len(password),
            'has_uppercase': bool(re.search(r'[A-Z]', password)),
            'has_lowercase': bool(re.search(r'[a-z]', password)),
            'has_digits': bool(re.search(r'\d', password)),
            'has_symbols': bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password)),
            'is_common': password.lower() in self.common_passwords,
            'has_sequential': self.check_sequential_patterns(password),
            'has_repeated': self.check_repeated_chars(password),
            'entropy': self.calculate_entropy(password),
            'score': 0,
            'strength_label': '',
            'crack_time': '',
            'breach_count': None
        }
        
        # Calculate overall score
        results['score'] = self.calculate_score(results)
        results['strength_label'] = self.get_strength_label(results['score'])
        results['crack_time'] = self.estimate_crack_time(password)
        
        return results
    
    def calculate_score(self, results):
        """Calculate password strength score (0-100)"""
        score = 0
        
        # Length scoring (max 30 points)
        if results['length'] >= 16:
            score += 30
        elif results['length'] >= 12:
            score += 25
        elif results['length'] >= 8:
            score += 15
        else:
            score += results['length'] * 2
        
        # Complexity scoring (max 40 points)
        if results['has_uppercase']:
            score += 10
        if results['has_lowercase']:
            score += 10
        if results['has_digits']:
            score += 10
        if results['has_symbols']:
            score += 10
        
        # Penalty for common passwords
        if results['is_common']:
            score -= 25
        
        # Penalty for sequential patterns
        if results['has_sequential']:
            score -= 10
        
        # Penalty for repeated characters
        if results['has_repeated']:
            score -= 10
        
        # Entropy bonus (max 30 points)
        entropy_score = min(30, int(results['entropy'] / 2))
        score += entropy_score
        
        # Ensure score is between 0 and 100
        return max(0, min(100, score))
    
    def get_strength_label(self, score):
        """Convert score to strength label"""
        if score >= 80:
            return "VERY STRONG"
        elif score >= 60:
            return "STRONG"
        elif score >= 40:
            return "MEDIUM"
        elif score >= 20:
            return "WEAK"
        else:
            return "VERY WEAK"
    
    def check_sequential_patterns(self, password):
        """Check for sequential patterns (123, abc, qwerty)"""
        password_lower = password.lower()
        
        # Common keyboard sequences
        sequences = [
            'qwerty', 'asdfgh', 'zxcvbn',
            '123456', '098765', 'abcdef',
            'qwertyuiop', 'asdfghjkl', 'zxcvbnm'
        ]
        
        for seq in sequences:
            if seq in password_lower or seq[::-1] in password_lower:
                return True
        
        # Check for sequential numbers
        for i in range(len(password) - 2):
            if password[i:i+3].isdigit():
                nums = [int(password[i]), int(password[i+1]), int(password[i+2])]
                if nums[1] - nums[0] == 1 and nums[2] - nums[1] == 1:
                    return True
                if nums[0] - nums[1] == 1 and nums[1] - nums[2] == 1:
                    return True
        
        return False
    
    def check_repeated_chars(self, password):
        """Check for repeated characters (aaa, 111)"""
        for i in range(len(password) - 2):
            if password[i] == password[i+1] == password[i+2]:
                return True
        return False
    
    def calculate_entropy(self, password):
        """Calculate password entropy (bits)"""
        charset_size = 0
        
        if re.search(r'[a-z]', password):
            charset_size += 26
        if re.search(r'[A-Z]', password):
            charset_size += 26
        if re.search(r'\d', password):
            charset_size += 10
        if re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            charset_size += 32
        
        if charset_size == 0:
            return 0
        
        entropy = len(password) * math.log2(charset_size)
        return round(entropy, 2)
    
    def estimate_crack_time(self, password):
        """Estimate time to crack password"""
        # Assume 100 billion attempts per second (modern GPU)
        attempts_per_second = 100_000_000_000
        
        charset_size = 0
        if re.search(r'[a-z]', password):
            charset_size += 26
        if re.search(r'[A-Z]', password):
            charset_size += 26
        if re.search(r'\d', password):
            charset_size += 10
        if re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            charset_size += 32
        
        if charset_size == 0:
            return "Instant"
        
        # Calculate total possible combinations
        total_combinations = charset_size ** len(password)
        
        # Average time to crack (half the search space)
        seconds = total_combinations / (2 * attempts_per_second)
        
        return self.format_time(seconds)
    
    def format_time(self, seconds):
        """Format seconds into human-readable time"""
        if seconds < 1:
            return "Instant"
        elif seconds < 60:
            return f"{int(seconds)} seconds"
        elif seconds < 3600:
            return f"{int(seconds / 60)} minutes"
        elif seconds < 86400:
            return f"{int(seconds / 3600)} hours"
        elif seconds < 2592000:
            return f"{int(seconds / 86400)} days"
        elif seconds < 31536000:
            return f"{int(seconds / 2592000)} months"
        else:
            years = int(seconds / 31536000)
            if years > 1000000000:
                return f"{years / 1000000000:.2f} billion years"
            elif years > 1000000:
                return f"{years / 1000000:.2f} million years"
            else:
                return f"{years:,} years"
    
    def check_pwned(self, password):
        """Check if password appears in Have I Been Pwned database"""
        try:
            # Hash the password with SHA-1
            sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
            
            # Use k-anonymity - only send first 5 chars of hash
            prefix = sha1_hash[:5]
            suffix = sha1_hash[5:]
            
            # Query HIBP API
            url = f"https://api.pwnedpasswords.com/range/{prefix}"
            response = requests.get(url, timeout=5)
            
            if response.status_code == 200:
                # Check if our hash suffix is in the response
                hashes = response.text.split('\r\n')
                for hash_entry in hashes:
                    hash_suffix, count = hash_entry.split(':')
                    if hash_suffix == suffix:
                        return int(count)
                return 0
            else:
                return None
        except Exception as e:
            print(f"{Fore.YELLOW}[!] Could not check Have I Been Pwned: {e}")
            return None
    
    def get_recommendations(self, results):
        """Generate security recommendations based on analysis"""
        recommendations = []
        
        if results['length'] < self.min_length:
            recommendations.append(
                f"❌ Increase length to at least {self.min_length} characters "
                f"(current: {results['length']})"
            )
        elif results['length'] < self.recommended_length:
            recommendations.append(
                f"⚠️  Consider increasing to {self.recommended_length}+ characters "
                f"for better security"
            )
        
        if not results['has_uppercase']:
            recommendations.append("❌ Add uppercase letters (A-Z)")
        
        if not results['has_lowercase']:
            recommendations.append("❌ Add lowercase letters (a-z)")
        
        if not results['has_digits']:
            recommendations.append("❌ Add numbers (0-9)")
        
        if not results['has_symbols']:
            recommendations.append("❌ Add special characters (!@#$%^&*)")
        
        if results['is_common']:
            recommendations.append("🚨 CRITICAL: This is a commonly used password - choose something unique!")
        
        if results['has_sequential']:
            recommendations.append("⚠️  Avoid sequential patterns (123, abc, qwerty)")
        
        if results['has_repeated']:
            recommendations.append("⚠️  Avoid repeated characters (aaa, 111)")
        
        if results['breach_count'] and results['breach_count'] > 0:
            recommendations.append(
                f"🚨 CRITICAL: Password found in {results['breach_count']:,} data breaches! "
                f"Change immediately!"
            )
        
        if not recommendations:
            recommendations.append("✅ Password meets security best practices!")
        
        return recommendations
    
    def display_results(self, results):
        """Display formatted analysis results"""
        print("\n" + "="*70)
        print(f"{Fore.CYAN}{'PASSWORD STRENGTH ANALYSIS REPORT':^70}")
        print("="*70 + "\n")
        
        # Strength score with color
        score = results['score']
        strength = results['strength_label']
        
        if score >= 80:
            color = Fore.GREEN
        elif score >= 60:
            color = Fore.LIGHTGREEN_EX
        elif score >= 40:
            color = Fore.YELLOW
        elif score >= 20:
            color = Fore.LIGHTRED_EX
        else:
            color = Fore.RED
        
        print(f"{Fore.WHITE}Overall Strength: {color}{strength} ({score}/100)")
        print(f"{Fore.WHITE}Password Length:  {len(results['password'])} characters")
        print(f"{Fore.WHITE}Entropy:          {results['entropy']} bits")
        print(f"{Fore.WHITE}Estimated Crack Time: {Fore.YELLOW}{results['crack_time']}")
        
        # Breach check result
        if results['breach_count'] is not None:
            if results['breach_count'] > 0:
                print(f"{Fore.RED}Breach Status:    Found in {results['breach_count']:,} breaches 🚨")
            else:
                print(f"{Fore.GREEN}Breach Status:    Not found in known breaches ✓")
        
        print("\n" + "-"*70)
        print(f"{Fore.CYAN}CHARACTER COMPOSITION:")
        print("-"*70)
        
        # Character composition
        checks = [
            ("Uppercase Letters (A-Z)", results['has_uppercase']),
            ("Lowercase Letters (a-z)", results['has_lowercase']),
            ("Numbers (0-9)", results['has_digits']),
            ("Special Characters (!@#$)", results['has_symbols'])
        ]
        
        for label, passed in checks:
            status = f"{Fore.GREEN}✓ Yes" if passed else f"{Fore.RED}✗ No"
            print(f"  {label:30s} {status}")
        
        print("\n" + "-"*70)
        print(f"{Fore.CYAN}SECURITY CHECKS:")
        print("-"*70)
        
        # Security checks
        security_checks = [
            ("Common Password", results['is_common'], True),  # True = bad if present
            ("Sequential Patterns", results['has_sequential'], True),
            ("Repeated Characters", results['has_repeated'], True)
        ]
        
        for label, value, is_negative in security_checks:
            if is_negative:
                status = f"{Fore.RED}✗ Detected" if value else f"{Fore.GREEN}✓ Not Found"
            else:
                status = f"{Fore.GREEN}✓ Yes" if value else f"{Fore.RED}✗ No"
            print(f"  {label:30s} {status}")
        
        # Recommendations
        print("\n" + "-"*70)
        print(f"{Fore.CYAN}RECOMMENDATIONS:")
        print("-"*70)
        
        recommendations = self.get_recommendations(results)
        for rec in recommendations:
            print(f"  {rec}")
        
        print("\n" + "="*70 + "\n")


def print_banner():
    """Display application banner"""
    banner = f"""
{Fore.CYAN}╔═══════════════════════════════════════════════════════════════════╗
║                                                                   ║
║           ADVANCED PASSWORD STRENGTH CHECKER v3.0                 ║
║                                                                   ║
║     Comprehensive password security analysis with breach check    ║
║                                                                   ║
╚═══════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
    """
    print(banner)


def print_tips():
    """Display password security tips"""
    tips = f"""
{Fore.YELLOW}💡 PASSWORD SECURITY TIPS:

  1. Use at least 12-16 characters
  2. Mix uppercase, lowercase, numbers, and symbols
  3. Avoid dictionary words and common passwords
  4. Don't use personal information (birthdays, names)
  5. Use a unique password for each account
  6. Consider using a passphrase (e.g., "Coffee!Morning@2026#Smile")
  7. Use a password manager to store passwords securely
  8. Enable two-factor authentication (2FA) when possible

{Fore.GREEN}✓ EXAMPLE STRONG PASSWORD: Tr0pic@l!Sunr1se#2026{Style.RESET_ALL}
    """
    print(tips)


def main():
    """Main application entry point"""
    print_banner()
    
    checker = PasswordStrengthChecker()
    
    while True:
        print(f"\n{Fore.WHITE}{'─'*70}")
        password = input(f"{Fore.CYAN}Enter password to analyze (or 'q' to quit, 'tips' for help): {Style.RESET_ALL}")
        
        if password.lower() == 'q':
            print(f"\n{Fore.GREEN}Thank you for using Password Strength Checker! Stay secure! 🔐{Style.RESET_ALL}\n")
            break
        
        if password.lower() == 'tips':
            print_tips()
            continue
        
        if not password:
            print(f"{Fore.RED}[!] Please enter a password{Style.RESET_ALL}")
            continue
        
        # Perform analysis
        print(f"\n{Fore.YELLOW}[*] Analyzing password...{Style.RESET_ALL}")
        results = checker.analyze_password(password)
        
        # Check Have I Been Pwned
        print(f"{Fore.YELLOW}[*] Checking against breach databases...{Style.RESET_ALL}")
        results['breach_count'] = checker.check_pwned(password)
        
        # Display results
        checker.display_results(results)
        
        # Ask if user wants to continue
        another = input(f"{Fore.CYAN}Analyze another password? (y/n): {Style.RESET_ALL}").lower()
        if another != 'y':
            print(f"\n{Fore.GREEN}Thank you for using Password Strength Checker! Stay secure! 🔐{Style.RESET_ALL}\n")
            break


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}[!] Program interrupted by user. Exiting...{Style.RESET_ALL}\n")
    except Exception as e:
        print(f"\n{Fore.RED}[!] Fatal error: {e}{Style.RESET_ALL}\n")
