#!/usr/bin/env python3
"""
browser_artifacts.py - Browser forensics artifact extractor

Extracts browsing history, downloads, and bookmarks from major browsers.

Author: ByteCreeper
Requirements: For encrypted data, additional tools may be needed.
"""

import argparse
import sys
import json
import os
import sqlite3
import shutil
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

def get_browser_paths():
    """Get browser profile paths for current OS"""
    paths = {}
    
    if sys.platform == 'win32':
        local = os.environ.get('LOCALAPPDATA', '')
        roaming = os.environ.get('APPDATA', '')
        
        paths['chrome'] = Path(local) / 'Google/Chrome/User Data/Default'
        paths['edge'] = Path(local) / 'Microsoft/Edge/User Data/Default'
        paths['firefox'] = Path(roaming) / 'Mozilla/Firefox/Profiles'
        paths['brave'] = Path(local) / 'BraveSoftware/Brave-Browser/User Data/Default'
    else:
        home = Path.home()
        paths['chrome'] = home / '.config/google-chrome/Default'
        paths['firefox'] = home / '.mozilla/firefox'
        paths['brave'] = home / '.config/BraveSoftware/Brave-Browser/Default'
    
    return paths

def webkit_time_to_datetime(webkit_time):
    """Convert WebKit timestamp to datetime"""
    if not webkit_time:
        return None
    try:
        # WebKit timestamps are microseconds since Jan 1, 1601
        epoch_start = datetime(1601, 1, 1)
        return epoch_start + timedelta(microseconds=webkit_time)
    except:
        return None

def firefox_time_to_datetime(firefox_time):
    """Convert Firefox timestamp to datetime"""
    if not firefox_time:
        return None
    try:
        # Firefox uses microseconds since epoch
        return datetime.fromtimestamp(firefox_time / 1000000)
    except:
        return None

def extract_chrome_history(profile_path):
    """Extract Chrome/Edge/Brave history"""
    history = []
    
    history_db = profile_path / 'History'
    if not history_db.exists():
        return history
    
    # Copy to temp file (database may be locked)
    with tempfile.NamedTemporaryFile(delete=False, suffix='.db') as tmp:
        shutil.copy2(history_db, tmp.name)
        tmp_path = tmp.name
    
    try:
        conn = sqlite3.connect(tmp_path)
        cursor = conn.cursor()
        
        # URLs
        cursor.execute('''
            SELECT url, title, visit_count, last_visit_time
            FROM urls
            ORDER BY last_visit_time DESC
            LIMIT 1000
        ''')
        
        for row in cursor.fetchall():
            history.append({
                'type': 'url',
                'url': row[0],
                'title': row[1],
                'visit_count': row[2],
                'last_visit': str(webkit_time_to_datetime(row[3]))
            })
        
        conn.close()
    except Exception as e:
        print(f"[!] Error reading history: {e}", file=sys.stderr)
    finally:
        os.unlink(tmp_path)
    
    return history

def extract_chrome_downloads(profile_path):
    """Extract Chrome downloads"""
    downloads = []
    
    history_db = profile_path / 'History'
    if not history_db.exists():
        return downloads
    
    with tempfile.NamedTemporaryFile(delete=False, suffix='.db') as tmp:
        shutil.copy2(history_db, tmp.name)
        tmp_path = tmp.name
    
    try:
        conn = sqlite3.connect(tmp_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT target_path, tab_url, total_bytes, start_time, end_time
            FROM downloads
            ORDER BY start_time DESC
            LIMIT 500
        ''')
        
        for row in cursor.fetchall():
            downloads.append({
                'path': row[0],
                'url': row[1],
                'size': row[2],
                'start_time': str(webkit_time_to_datetime(row[3])),
                'end_time': str(webkit_time_to_datetime(row[4]))
            })
        
        conn.close()
    except Exception as e:
        print(f"[!] Error reading downloads: {e}", file=sys.stderr)
    finally:
        os.unlink(tmp_path)
    
    return downloads

def extract_firefox_history(profile_path):
    """Extract Firefox history"""
    history = []
    
    # Find the profile directory
    if profile_path.is_dir() and not (profile_path / 'places.sqlite').exists():
        # Look for default profile
        for item in profile_path.iterdir():
            if item.is_dir() and 'default' in item.name.lower():
                profile_path = item
                break
    
    places_db = profile_path / 'places.sqlite'
    if not places_db.exists():
        return history
    
    with tempfile.NamedTemporaryFile(delete=False, suffix='.db') as tmp:
        shutil.copy2(places_db, tmp.name)
        tmp_path = tmp.name
    
    try:
        conn = sqlite3.connect(tmp_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT url, title, visit_count, last_visit_date
            FROM moz_places
            WHERE visit_count > 0
            ORDER BY last_visit_date DESC
            LIMIT 1000
        ''')
        
        for row in cursor.fetchall():
            history.append({
                'type': 'url',
                'url': row[0],
                'title': row[1],
                'visit_count': row[2],
                'last_visit': str(firefox_time_to_datetime(row[3]))
            })
        
        conn.close()
    except Exception as e:
        print(f"[!] Error reading Firefox history: {e}", file=sys.stderr)
    finally:
        os.unlink(tmp_path)
    
    return history

def extract_all_browsers(browsers=None):
    """Extract artifacts from all browsers"""
    results = {}
    paths = get_browser_paths()
    
    browser_list = browsers if browsers else ['chrome', 'edge', 'firefox', 'brave']
    
    for browser in browser_list:
        if browser not in paths:
            continue
        
        path = paths[browser]
        if not path.exists():
            continue
        
        print(f"[*] Extracting from {browser}...", file=sys.stderr)
        
        results[browser] = {
            'profile_path': str(path),
            'history': [],
            'downloads': []
        }
        
        if browser in ['chrome', 'edge', 'brave']:
            results[browser]['history'] = extract_chrome_history(path)
            results[browser]['downloads'] = extract_chrome_downloads(path)
        elif browser == 'firefox':
            results[browser]['history'] = extract_firefox_history(path)
    
    return results

def print_results(results):
    print(f"\n{'='*60}")
    print("Browser Artifacts")
    print('='*60)
    
    for browser, data in results.items():
        print(f"\n[{browser.upper()}]")
        print(f"Profile: {data['profile_path']}")
        
        if data['history']:
            print(f"\nRecent History ({len(data['history'])} entries):")
            for entry in data['history'][:15]:
                title = (entry.get('title') or 'No Title')[:40]
                url = entry['url'][:60]
                print(f"  {title}")
                print(f"    {url}")
        
        if data.get('downloads'):
            print(f"\nRecent Downloads ({len(data['downloads'])} entries):")
            for dl in data['downloads'][:10]:
                print(f"  {dl['path']}")
                print(f"    From: {dl['url'][:60]}")

def main():
    parser = argparse.ArgumentParser(description="Browser artifact extractor")
    parser.add_argument("-b", "--browsers", help="Browsers to check (comma-separated)")
    parser.add_argument("-p", "--profile", help="Custom profile path")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    browsers = args.browsers.split(',') if args.browsers else None
    
    results = extract_all_browsers(browsers)
    
    if not results:
        print("[!] No browser artifacts found", file=sys.stderr)
        sys.exit(1)
    
    if args.json:
        output = json.dumps(results, indent=2, default=str)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        print_results(results)

if __name__ == "__main__":
    main()
