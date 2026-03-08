"""
SafeChat — Secure Local Messaging
Entry point. Run: python main.py
Requires: pip install cryptography
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gui.main_window import main

if __name__ == "__main__":
    main()
