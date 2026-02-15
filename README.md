# 🔐 Advanced Password Strength Checker

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Security](https://img.shields.io/badge/Security-HIBP_API-red.svg)](https://haveibeenpwned.com/)

A comprehensive command-line tool for analyzing password security with breach detection, entropy calculation, and detailed recommendations.

![Password Checker Demo](screenshot.png)

## 🌟 Features

### Core Analysis
- ✅ **Password Strength Scoring** (0-100 scale)
- ✅ **Character Complexity Analysis** (uppercase, lowercase, digits, symbols)
- ✅ **Length Validation** (minimum 8, recommended 12+ characters)
- ✅ **Entropy Calculation** (bits of randomness)
- ✅ **Crack Time Estimation** (based on modern GPU capabilities)

### Advanced Security Checks
- 🔍 **Common Password Detection** (50+ most common passwords)
- 🔍 **Sequential Pattern Detection** (123, abc, qwerty)
- 🔍 **Repeated Character Detection** (aaa, 111)
- 🌐 **Have I Been Pwned Integration** (checks against 600M+ breached passwords)

### User Experience
- 🎨 **Color-Coded Output** (visual feedback for strength levels)
- 📊 **Detailed Reports** (comprehensive analysis breakdown)
- 💡 **Actionable Recommendations** (specific improvement suggestions)
- 🔄 **Interactive Mode** (test multiple passwords in one session)

---

## 🚀 Installation

### Prerequisites
- Python 3.8 or higher
- pip (Python package manager)

### Setup
```bash
# Clone the repository
git clone https://github.com/prabinbishwokarma/password-strength-checker.git
cd password-strength-checker

# Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

---

## 💻 Usage

### Basic Usage
```bash
python3 password_checker.py
```

### Example Session
```
Enter password (or 'q' to quit): MyP@ssw0rd2026

[*] Analyzing...
[*] Checking breaches...

======================================================================
                    PASSWORD STRENGTH ANALYSIS
======================================================================

Strength: STRONG (68/100)
Length: 14 characters
Entropy: 82.71 bits
Crack Time: 2.3 million years

Breaches: Not found ✓

----------------------------------------------------------------------
CHARACTER COMPOSITION:
----------------------------------------------------------------------
  Uppercase (A-Z)      ✓
  Lowercase (a-z)      ✓
  Numbers (0-9)        ✓
  Symbols (!@#$)       ✓

----------------------------------------------------------------------
RECOMMENDATIONS:
----------------------------------------------------------------------
  ✅ Password meets security best practices!

======================================================================
```

---

## 📊 Strength Levels

| Score | Label | Description |
|-------|-------|-------------|
| 80-100 | **VERY STRONG** 🟢 | Excellent security - resistant to attacks |
| 60-79 | **STRONG** 🟡 | Good security - suitable for most accounts |
| 40-59 | **MEDIUM** 🟠 | Moderate security - consider improving |
| 20-39 | **WEAK** 🔴 | Poor security - vulnerable to attacks |
| 0-19 | **VERY WEAK** ⚫ | Extremely vulnerable - change immediately |

---

## 🔬 How It Works

### 1. **Complexity Analysis**
Checks for presence of:
- Uppercase letters (A-Z)
- Lowercase letters (a-z)
- Numbers (0-9)
- Special characters (!@#$%^&*)

### 2. **Pattern Detection**
Identifies common weak patterns:
- **Sequential**: 123, abc, qwerty
- **Repeated**: aaa, 111
- **Common**: Checks against database of 50+ common passwords

### 3. **Entropy Calculation**
Measures password randomness:
```
Entropy = length × log2(charset_size)
```

### 4. **Crack Time Estimation**
Based on:
- Character set size
- Password length
- Modern GPU capabilities (100 billion attempts/second)

### 5. **Breach Database Check**
Uses **Have I Been Pwned** API with k-anonymity:
- Only sends first 5 characters of SHA-1 hash
- Protects password privacy
- Checks against 600M+ breached passwords

---

## 🛡️ Security Features

### Privacy Protection
- ✅ **No password storage** - analysis happens locally
- ✅ **k-Anonymity** - HIBP API uses hashed prefix only
- ✅ **No logging** - passwords are never written to disk
- ✅ **Secure communication** - HTTPS for all API calls

### Best Practices
- Uses industry-standard entropy calculation
- Follows NIST password guidelines
- Implements OWASP recommendations
- Checks against real-world breach data

---

## 📁 Project Structure
```
password-strength-checker/
├── password_checker.py      # Main application
├── common_passwords.txt     # Database of common passwords
├── requirements.txt         # Python dependencies
├── README.md               # Documentation
└── venv/                   # Virtual environment (not in repo)
```

---

## 🔧 Dependencies
```
colorama==0.4.6   # Terminal color output
requests==2.31.0  # HTTP requests for HIBP API
```

---

## 🎯 Use Cases

### For Individuals
- ✅ Test password strength before using
- ✅ Identify weak passwords in use
- ✅ Learn password security best practices
- ✅ Check if passwords have been breached

### For Security Professionals
- ✅ Password policy validation
- ✅ User education and training
- ✅ Security awareness demonstrations
- ✅ Compliance checking (NIST, OWASP)

### For Developers
- ✅ Integration into registration flows
- ✅ Password strength meters
- ✅ Security tool testing
- ✅ Learning cryptographic concepts

---

## 🚧 Limitations

- ⚠️ **Not a password generator** - only analyzes existing passwords
- ⚠️ **Requires internet** - for breach database checks
- ⚠️ **Command-line only** - no GUI (intentional for security)
- ⚠️ **English-focused** - common password list is English-based

---

## 🔮 Future Enhancements

Planned features:
- [ ] Password generation with custom rules
- [ ] Export reports to JSON/CSV
- [ ] Batch password analysis from file
- [ ] Custom common password lists
- [ ] Multi-language support
- [ ] API mode for integration

---

## 📚 Educational Value

This project demonstrates:
- **Security Concepts**: Entropy, brute force, breach detection
- **API Integration**: RESTful API usage, k-anonymity
- **Python Skills**: OOP, regex, error handling, external libraries
- **Best Practices**: Virtual environments, requirements management
- **User Experience**: Colored output, clear feedback, interactive design

---

## 🤝 Contributing

Contributions are welcome! Areas for improvement:
- Additional pattern detection algorithms
- Support for more languages
- Performance optimizations
- Additional breach databases
- GUI development

---

## 📜 License

MIT License - feel free to use for learning and projects!

---

## 👤 Author

**Prabin Bishwokarma**
- GitHub: [@prabinbishwokarma](https://github.com/prabinbishwokarma)
- LinkedIn: [linkedin.com/in/bkprabin](https://linkedin.com/in/bkprabin)

---

## 🙏 Acknowledgments

- [Have I Been Pwned](https://haveibeenpwned.com/) - Troy Hunt's breach database API
- [OWASP](https://owasp.org/) - Security best practices
- [NIST](https://www.nist.gov/) - Password guidelines

---

## 📞 Support

Found a bug or have a suggestion?
- Open an issue on GitHub
- Email: prabinbishwokarma77@outlook.com

---

<div align="center">

**⭐ If you find this tool useful, please give it a star!**

Made with 💙 for the cybersecurity community

</div>
