#!/usr/bin/env python3
"""
prefetch_parser.py - Windows Prefetch file parser

Parses Windows Prefetch files to show program execution history.

Author: ByteCreeper

Note: Prefetch files contain execution timestamps and loaded DLLs.
      Located in C:\\Windows\\Prefetch
"""

import argparse
import sys
import json
import os
import struct
from datetime import datetime, timedelta
from pathlib import Path

def filetime_to_datetime(filetime):
    """Convert Windows FILETIME to datetime"""
    if filetime == 0:
        return None
    try:
        # FILETIME is 100-nanosecond intervals since Jan 1, 1601
        epoch_start = datetime(1601, 1, 1)
        return epoch_start + timedelta(microseconds=filetime / 10)
    except:
        return None

def decompress_prefetch(data):
    """Decompress MAM compressed prefetch (Windows 10+)"""
    if data[:4] == b'MAM\x04':
        try:
            import lzma
            # Skip MAM header (8 bytes) and decompress
            decompressed_size = struct.unpack('<I', data[4:8])[0]
            compressed = data[8:]
            # Windows uses a modified LZMA format
            return data  # Return as-is for now, full decompression complex
        except:
            pass
    return data

def parse_prefetch_file(filepath):
    """Parse a single prefetch file"""
    result = {
        'filename': os.path.basename(filepath),
        'executable': None,
        'run_count': 0,
        'last_run_times': [],
        'error': None
    }
    
    try:
        with open(filepath, 'rb') as f:
            data = f.read()
        
        # Check for compression (Windows 10+)
        if data[:4] == b'MAM\x04':
            result['compressed'] = True
            # Basic info from filename
            basename = os.path.basename(filepath)
            if '-' in basename:
                result['executable'] = basename.split('-')[0]
            result['note'] = 'Compressed format (Win10+), limited parsing'
            return result
        
        # Check signature
        if len(data) < 84:
            result['error'] = 'File too small'
            return result
        
        # Parse header
        signature = struct.unpack('<I', data[0:4])[0]
        
        if signature == 0x11:  # Windows XP
            version = 'XP'
            name_offset = 16
        elif signature == 0x17:  # Windows Vista/7
            version = 'Vista/7'
            name_offset = 16
        elif signature == 0x1A:  # Windows 8
            version = '8'
            name_offset = 16
        elif signature == 0x1E:  # Windows 8.1
            version = '8.1'
            name_offset = 16
        else:
            result['error'] = f'Unknown signature: {hex(signature)}'
            return result
        
        result['version'] = version
        
        # Get file size from header
        file_size = struct.unpack('<I', data[4:8])[0]
        
        # Get executable name (Unicode)
        name_len = struct.unpack('<I', data[12:16])[0]
        name_data = data[name_offset:name_offset + 60]
        
        try:
            # Find null terminator
            null_pos = name_data.find(b'\x00\x00')
            if null_pos > 0:
                name_data = name_data[:null_pos+1]
            result['executable'] = name_data.decode('utf-16-le', errors='ignore').rstrip('\x00')
        except:
            pass
        
        # Run count (offset varies by version)
        if version == 'XP':
            run_count_offset = 144
        else:
            run_count_offset = 152
        
        if len(data) > run_count_offset + 4:
            result['run_count'] = struct.unpack('<I', data[run_count_offset:run_count_offset+4])[0]
        
        # Last run time(s)
        if version in ['Vista/7', '8', '8.1']:
            time_offset = 128
            for i in range(8):  # Up to 8 last run times
                if len(data) >= time_offset + 8:
                    ft = struct.unpack('<Q', data[time_offset:time_offset+8])[0]
                    dt = filetime_to_datetime(ft)
                    if dt and dt.year > 2000:
                        result['last_run_times'].append(str(dt))
                    time_offset += 8
        
    except Exception as e:
        result['error'] = str(e)
    
    return result

def scan_prefetch_directory(prefetch_dir=None):
    """Scan prefetch directory and parse all files"""
    if prefetch_dir is None:
        prefetch_dir = Path(r'C:\Windows\Prefetch')
    else:
        prefetch_dir = Path(prefetch_dir)
    
    if not prefetch_dir.exists():
        return []
    
    results = []
    
    for filepath in prefetch_dir.glob('*.pf'):
        result = parse_prefetch_file(str(filepath))
        
        # Add file metadata
        stat = filepath.stat()
        result['file_modified'] = str(datetime.fromtimestamp(stat.st_mtime))
        result['file_created'] = str(datetime.fromtimestamp(stat.st_ctime))
        
        results.append(result)
    
    # Sort by modification time
    results.sort(key=lambda x: x.get('file_modified', ''), reverse=True)
    
    return results

def main():
    parser = argparse.ArgumentParser(description="Windows Prefetch parser")
    parser.add_argument("-d", "--directory", help="Prefetch directory (default: C:\\Windows\\Prefetch)")
    parser.add_argument("-f", "--file", help="Single prefetch file to parse")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    if sys.platform != 'win32':
        print("[!] Prefetch files are Windows-specific", file=sys.stderr)
        print("[*] You can still parse .pf files copied from Windows", file=sys.stderr)
    
    if args.file:
        results = [parse_prefetch_file(args.file)]
    else:
        print(f"[*] Scanning prefetch directory...", file=sys.stderr)
        results = scan_prefetch_directory(args.directory)
    
    if not results:
        print("[!] No prefetch files found", file=sys.stderr)
        sys.exit(1)
    
    print(f"[*] Found {len(results)} prefetch files", file=sys.stderr)
    
    if args.json:
        output = json.dumps(results, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        print(f"\n{'='*70}")
        print(f"Prefetch Analysis ({len(results)} files)")
        print('='*70)
        
        for r in results[:50]:
            exe = r.get('executable', r['filename'])
            runs = r.get('run_count', '?')
            modified = r.get('file_modified', 'Unknown')
            
            print(f"\n{exe}")
            print(f"  Run count: {runs}")
            print(f"  File modified: {modified}")
            
            if r.get('last_run_times'):
                print(f"  Last runs: {', '.join(r['last_run_times'][:3])}")
            
            if r.get('error'):
                print(f"  [Error: {r['error']}]")

if __name__ == "__main__":
    main()
