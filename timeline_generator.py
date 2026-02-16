#!/usr/bin/env python3
"""
timeline_generator.py - Forensic timeline generator

Creates a timeline from file system metadata and other artifacts.

Author: ByteCreeper
"""

import argparse
import sys
import json
import os
from datetime import datetime
from pathlib import Path
from collections import defaultdict

def scan_directory(path, max_depth=3, max_files=10000):
    """Scan directory for file metadata"""
    entries = []
    file_count = 0
    
    path = Path(path)
    
    for root, dirs, files in os.walk(path):
        # Calculate depth
        depth = len(Path(root).relative_to(path).parts)
        if depth > max_depth:
            dirs.clear()
            continue
        
        for filename in files:
            if file_count >= max_files:
                return entries
            
            filepath = Path(root) / filename
            
            try:
                stat = filepath.stat()
                
                entries.append({
                    'path': str(filepath),
                    'name': filename,
                    'created': datetime.fromtimestamp(stat.st_ctime),
                    'modified': datetime.fromtimestamp(stat.st_mtime),
                    'accessed': datetime.fromtimestamp(stat.st_atime),
                    'size': stat.st_size,
                })
                
                file_count += 1
                
            except (PermissionError, OSError):
                continue
    
    return entries

def create_timeline(entries, event_type='all'):
    """Create timeline from file entries"""
    timeline = []
    
    for entry in entries:
        if event_type in ['all', 'created']:
            timeline.append({
                'timestamp': entry['created'],
                'type': 'created',
                'path': entry['path'],
                'name': entry['name'],
                'size': entry['size'],
            })
        
        if event_type in ['all', 'modified']:
            if entry['modified'] != entry['created']:
                timeline.append({
                    'timestamp': entry['modified'],
                    'type': 'modified',
                    'path': entry['path'],
                    'name': entry['name'],
                    'size': entry['size'],
                })
        
        if event_type in ['all', 'accessed']:
            if entry['accessed'] != entry['modified']:
                timeline.append({
                    'timestamp': entry['accessed'],
                    'type': 'accessed',
                    'path': entry['path'],
                    'name': entry['name'],
                })
    
    # Sort by timestamp
    timeline.sort(key=lambda x: x['timestamp'], reverse=True)
    
    return timeline

def filter_timeline(timeline, start=None, end=None, extension=None, keyword=None):
    """Filter timeline entries"""
    filtered = timeline
    
    if start:
        start_dt = datetime.fromisoformat(start)
        filtered = [e for e in filtered if e['timestamp'] >= start_dt]
    
    if end:
        end_dt = datetime.fromisoformat(end)
        filtered = [e for e in filtered if e['timestamp'] <= end_dt]
    
    if extension:
        extensions = [ext.lower().strip('.') for ext in extension.split(',')]
        filtered = [e for e in filtered if e['name'].rsplit('.', 1)[-1].lower() in extensions]
    
    if keyword:
        keywords = [k.lower() for k in keyword.split(',')]
        filtered = [e for e in filtered if any(k in e['path'].lower() for k in keywords)]
    
    return filtered

def analyze_timeline(timeline):
    """Analyze timeline for patterns"""
    analysis = {
        'total_events': len(timeline),
        'by_type': defaultdict(int),
        'by_hour': defaultdict(int),
        'by_extension': defaultdict(int),
        'recent_executables': [],
        'suspicious_times': [],
    }
    
    for entry in timeline:
        analysis['by_type'][entry['type']] += 1
        analysis['by_hour'][entry['timestamp'].hour] += 1
        
        ext = entry['name'].rsplit('.', 1)[-1].lower() if '.' in entry['name'] else 'no_ext'
        analysis['by_extension'][ext] += 1
        
        # Track executables
        if ext in ['exe', 'dll', 'ps1', 'bat', 'cmd', 'vbs', 'js']:
            analysis['recent_executables'].append({
                'timestamp': entry['timestamp'].isoformat(),
                'type': entry['type'],
                'path': entry['path'],
            })
        
        # Flag unusual times (midnight to 5am)
        if 0 <= entry['timestamp'].hour < 5:
            analysis['suspicious_times'].append({
                'timestamp': entry['timestamp'].isoformat(),
                'path': entry['path'],
            })
    
    analysis['by_type'] = dict(analysis['by_type'])
    analysis['by_hour'] = dict(sorted(analysis['by_hour'].items()))
    analysis['by_extension'] = dict(sorted(analysis['by_extension'].items(), key=lambda x: x[1], reverse=True)[:20])
    analysis['recent_executables'] = analysis['recent_executables'][:50]
    analysis['suspicious_times'] = analysis['suspicious_times'][:30]
    
    return analysis

def print_timeline(timeline, limit=50):
    """Print timeline"""
    print(f"\n{'='*80}")
    print(f"File System Timeline ({len(timeline)} events)")
    print('='*80)
    
    print(f"\n{'TIMESTAMP':<22} {'TYPE':<10} {'FILE'}")
    print('-'*80)
    
    for entry in timeline[:limit]:
        ts = entry['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
        print(f"{ts:<22} {entry['type']:<10} {entry['name'][:45]}")
    
    if len(timeline) > limit:
        print(f"\n... and {len(timeline) - limit} more events")

def main():
    parser = argparse.ArgumentParser(description="Forensic timeline generator")
    parser.add_argument("path", nargs='?', default='.', help="Path to scan")
    parser.add_argument("-d", "--depth", type=int, default=3, help="Max directory depth")
    parser.add_argument("-m", "--max-files", type=int, default=10000, help="Max files to scan")
    parser.add_argument("--start", help="Start time filter (ISO format)")
    parser.add_argument("--end", help="End time filter (ISO format)")
    parser.add_argument("-e", "--extension", help="Filter by extension(s)")
    parser.add_argument("-k", "--keyword", help="Filter by keyword(s)")
    parser.add_argument("--type", choices=['all', 'created', 'modified', 'accessed'], default='all')
    parser.add_argument("-n", "--limit", type=int, default=50, help="Limit output")
    parser.add_argument("--analyze", action="store_true", help="Show analysis")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    print(f"[*] Scanning: {args.path}", file=sys.stderr)
    entries = scan_directory(args.path, args.depth, args.max_files)
    print(f"[*] Found {len(entries)} files", file=sys.stderr)
    
    timeline = create_timeline(entries, args.type)
    timeline = filter_timeline(timeline, args.start, args.end, args.extension, args.keyword)
    print(f"[*] Generated {len(timeline)} timeline events", file=sys.stderr)
    
    if args.analyze:
        analysis = analyze_timeline(timeline)
    
    if args.json:
        output_data = {
            'timeline': [{**e, 'timestamp': e['timestamp'].isoformat()} for e in timeline],
        }
        if args.analyze:
            output_data['analysis'] = analysis
        
        output = json.dumps(output_data, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        print_timeline(timeline, args.limit)
        
        if args.analyze:
            print(f"\n[Analysis]")
            print(f"Events by type: {analysis['by_type']}")
            print(f"\nTop extensions: {list(analysis['by_extension'].items())[:10]}")
            
            if analysis['recent_executables']:
                print(f"\n[Recent Executables]")
                for e in analysis['recent_executables'][:10]:
                    print(f"  {e['timestamp']} [{e['type']}] {e['path']}")

if __name__ == "__main__":
    main()
