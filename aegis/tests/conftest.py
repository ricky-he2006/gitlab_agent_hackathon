# conftest.py - Pytest configuration

import sys

# Fix import path to use src/aegis instead of root aegis
# Remove any paths that contain 'aegis' but not 'site-packages' or 'src'
sys.path = [p for p in sys.path if 'aegis' not in p or 'site-packages' in p or 'src' in p]

# Add the src directory at the beginning
sys.path.insert(0, '/home/rickyhe2006/Documents/codingProject/GitLab_AI_Hackathon/aegis/src')
