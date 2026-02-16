#!/usr/bin/env python3
"""
usn_parser.py - USN Journal parser

Parses NTFS USN (Update Sequence Number) Journal for file system activity.

Author: ByteCreeper

Note: Requires administrator privileges and Windows.
      USN Journal tracks file system changes.
"""

import argparse
import sys
import json
import subprocess
from datetime import datetime, timedelta

# USN Reason codes
USN_REASONS = {
    0x00000001: 'DATA_OVERWRITE',
    0x00000002: 'DATA_EXTEND',
    0x00000004: 'DATA_TRUNCATION',
    0x00000010: 'NAMED_DATA_OVERWRITE',
    0x00000020: 'NAMED_DATA_EXTEND',
    0x00000040: 'NAMED_DATA_TRUNCATION',
    0x00000100: 'FILE_CREATE',
    0x00000200: 'FILE_DELETE',
    0x00000400: 'EA_CHANGE',
    0x00000800: 'SECURITY_CHANGE',
    0x00001000: 'RENAME_OLD_NAME',
    0x00002000: 'RENAME_NEW_NAME',
    0x00004000: 'INDEXABLE_CHANGE',
    0x00008000: 'BASIC_INFO_CHANGE',
    0x00010000: 'HARD_LINK_CHANGE',
    0x00020000: 'COMPRESSION_CHANGE',
    0x00040000: 'ENCRYPTION_CHANGE',
    0x00080000: 'OBJECT_ID_CHANGE',
    0x00100000: 'REPARSE_POINT_CHANGE',
    0x00200000: 'STREAM_CHANGE',
    0x80000000: 'CLOSE',
}

def decode_reason(reason_code):
    """Decode USN reason flags"""
    reasons = []
    for code, name in USN_REASONS.items():
        if reason_code & code:
            reasons.append(name)
    return reasons

def query_usn_journal(drive='C:', count=1000):
    """Query USN Journal using fsutil"""
    if sys.platform != 'win32':
        return None, "USN Journal requires Windows"
    
    try:
        # Get journal info
        info_result = subprocess.run(
            ['fsutil', 'usn', 'queryjournal', drive],
            capture_output=True,
            text=True,
            timeout=30
        )
        
        # Read journal entries
        read_result = subprocess.run(
            ['fsutil', 'usn', 'readjournal', drive, 'csv'],
            capture_output=True,
            text=True,
            timeout=60
        )
        
        return {
            'info': info_result.stdout,
            'entries': read_result.stdout
        }, None
        
    except subprocess.TimeoutExpired:
        return None, "Timeout reading USN journal"
    except Exception as e:
        return None, str(e)

def parse_usn_output(output):
    """Parse fsutil USN output"""
    entries = []
    
    if not output:
        return entries
    
    lines = output.strip().split('\n')
    
    for line in lines[1:]:  # Skip header
        parts = line.split(',')
        if len(parts) >= 7:
            try:
                reason_code = int(parts[4], 16) if parts[4].startswith('0x') else int(parts[4])
                reasons = decode_reason(reason_code)
                
                entries.append({
                    'usn': parts[0],
                    'filename': parts[1],
                    'file_attributes': parts[2],
                    'timestamp': parts[3],
                    'reason': reasons,
                    'source_info': parts[5] if len(parts) > 5 else '',
                    'security_id': parts[6] if len(parts) > 6 else '',
                })
            except:
                continue
    
    return entries

def analyze_usn_entries(entries):
    """Analyze USN entries for interesting patterns"""
    analysis = {
        'total_entries': len(entries),
        'created_files': [],
        'deleted_files': [],
        'renamed_files': [],
        'security_changes': [],
        'exe_activity': [],
    }
    
    for entry in entries:
        reasons = entry.get('reason', [])
        filename = entry.get('filename', '')
        
        if 'FILE_CREATE' in reasons:
            analysis['created_files'].append(entry)
        
        if 'FILE_DELETE' in reasons:
            analysis['deleted_files'].append(entry)
        
        if 'RENAME_NEW_NAME' in reasons:
            analysis['renamed_files'].append(entry)
        
        if 'SECURITY_CHANGE' in reasons:
            analysis['security_changes'].append(entry)
        
        # Track executable activity
        if filename.lower().endswith(('.exe', '.dll', '.ps1', '.bat', '.cmd', '.vbs')):
            analysis['exe_activity'].append(entry)
    
    # Limit results
    for key in analysis:
        if isinstance(analysis[key], list):
            analysis[key] = analysis[key][:100]
    
    return analysis

def main():
    parser = argparse.ArgumentParser(description="USN Journal parser")
    parser.add_argument("-d", "--drive", default="C:", help="Drive letter (default: C:)")
    parser.add_argument("-n", "--count", type=int, default=1000, help="Number of entries")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    if sys.platform != 'win32':
        print("[!] USN Journal parsing requires Windows", file=sys.stderr)
        sys.exit(1)
    
    # Check for admin
    import ctypes
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("[!] Administrator privileges required", file=sys.stderr)
        sys.exit(1)
    
    print(f"[*] Reading USN Journal from {args.drive}...", file=sys.stderr)
    
    data, error = query_usn_journal(args.drive, args.count)
    
    if error:
        print(f"[!] Error: {error}", file=sys.stderr)
        sys.exit(1)
    
    entries = parse_usn_output(data.get('entries', ''))
    print(f"[*] Parsed {len(entries)} entries", file=sys.stderr)
    
    analysis = analyze_usn_entries(entries)
    
    if args.json:
        output = json.dumps(analysis, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        print(f"\n{'='*60}")
        print(f"USN Journal Analysis - {args.drive}")
        print('='*60)
        
        print(f"\nTotal Entries: {analysis['total_entries']}")
        
        if analysis['exe_activity']:
            print(f"\n[Executable Activity] ({len(analysis['exe_activity'])})")
            for e in analysis['exe_activity'][:20]:
                print(f"  {e['filename']}: {', '.join(e['reason'])}")
        
        if analysis['created_files']:
            print(f"\n[Recently Created] ({len(analysis['created_files'])})")
            for e in analysis['created_files'][:15]:
                print(f"  {e['filename']}")
        
        if analysis['deleted_files']:
            print(f"\n[Recently Deleted] ({len(analysis['deleted_files'])})")
            for e in analysis['deleted_files'][:15]:
                print(f"  {e['filename']}")

if __name__ == "__main__":
    main()
