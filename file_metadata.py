#!/usr/bin/env python3
"""
file_metadata.py - File metadata and hash calculator

Extracts metadata and calculates hashes for forensic analysis.

Author: ByteCreeper
"""

import argparse
import sys
import json
import os
import hashlib
import stat
from datetime import datetime
from pathlib import Path

def get_file_hashes(filepath, algorithms=['md5', 'sha1', 'sha256']):
    """Calculate file hashes"""
    hashes = {}
    
    hash_objs = {alg: hashlib.new(alg) for alg in algorithms}
    
    try:
        with open(filepath, 'rb') as f:
            while chunk := f.read(65536):
                for h in hash_objs.values():
                    h.update(chunk)
        
        for alg, h in hash_objs.items():
            hashes[alg] = h.hexdigest()
            
    except Exception as e:
        hashes['error'] = str(e)
    
    return hashes

def get_file_metadata(filepath):
    """Get comprehensive file metadata"""
    path = Path(filepath)
    
    if not path.exists():
        return {'error': 'File not found'}
    
    try:
        stat_info = path.stat()
        
        metadata = {
            'path': str(path.absolute()),
            'name': path.name,
            'extension': path.suffix,
            'size_bytes': stat_info.st_size,
            'size_human': format_size(stat_info.st_size),
            
            # Timestamps
            'created': datetime.fromtimestamp(stat_info.st_ctime).isoformat(),
            'modified': datetime.fromtimestamp(stat_info.st_mtime).isoformat(),
            'accessed': datetime.fromtimestamp(stat_info.st_atime).isoformat(),
            
            # Type
            'is_file': path.is_file(),
            'is_dir': path.is_dir(),
            'is_symlink': path.is_symlink(),
        }
        
        # Permissions
        mode = stat_info.st_mode
        metadata['permissions'] = {
            'mode': oct(mode),
            'readable': os.access(filepath, os.R_OK),
            'writable': os.access(filepath, os.W_OK),
            'executable': os.access(filepath, os.X_OK),
        }
        
        # Windows-specific
        if sys.platform == 'win32':
            attrs = []
            FILE_ATTRIBUTE_HIDDEN = 0x02
            FILE_ATTRIBUTE_SYSTEM = 0x04
            FILE_ATTRIBUTE_ARCHIVE = 0x20
            
            try:
                import ctypes
                file_attrs = ctypes.windll.kernel32.GetFileAttributesW(str(filepath))
                if file_attrs & FILE_ATTRIBUTE_HIDDEN:
                    attrs.append('hidden')
                if file_attrs & FILE_ATTRIBUTE_SYSTEM:
                    attrs.append('system')
                if file_attrs & FILE_ATTRIBUTE_ARCHIVE:
                    attrs.append('archive')
                metadata['windows_attributes'] = attrs
            except:
                pass
        
        # Owner (Unix)
        if sys.platform != 'win32':
            try:
                import pwd
                import grp
                metadata['owner'] = pwd.getpwuid(stat_info.st_uid).pw_name
                metadata['group'] = grp.getgrgid(stat_info.st_gid).gr_name
            except:
                metadata['uid'] = stat_info.st_uid
                metadata['gid'] = stat_info.st_gid
        
        # Symlink target
        if path.is_symlink():
            try:
                metadata['symlink_target'] = str(path.resolve())
            except:
                pass
        
        # File signature (magic bytes)
        if path.is_file() and stat_info.st_size > 0:
            try:
                with open(filepath, 'rb') as f:
                    header = f.read(16)
                    metadata['magic_bytes'] = header.hex()
                    metadata['file_type'] = identify_file_type(header)
            except:
                pass
        
    except Exception as e:
        return {'error': str(e)}
    
    return metadata

def format_size(size):
    """Format size in human-readable format"""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size < 1024:
            return f"{size:.2f} {unit}"
        size /= 1024
    return f"{size:.2f} PB"

def identify_file_type(header):
    """Identify file type from magic bytes"""
    signatures = {
        b'\x4D\x5A': 'PE Executable (EXE/DLL)',
        b'\x7F\x45\x4C\x46': 'ELF Executable',
        b'\x50\x4B\x03\x04': 'ZIP Archive',
        b'\x50\x4B\x05\x06': 'ZIP Archive (empty)',
        b'\x52\x61\x72\x21': 'RAR Archive',
        b'\x1F\x8B': 'GZIP',
        b'\x42\x5A\x68': 'BZIP2',
        b'\x25\x50\x44\x46': 'PDF Document',
        b'\xD0\xCF\x11\xE0': 'MS Office (OLE)',
        b'\x50\x4B\x03\x04\x14': 'MS Office (OOXML)',
        b'\x89\x50\x4E\x47': 'PNG Image',
        b'\xFF\xD8\xFF': 'JPEG Image',
        b'\x47\x49\x46\x38': 'GIF Image',
        b'\x49\x44\x33': 'MP3 Audio',
        b'\x00\x00\x00\x14\x66\x74\x79\x70': 'MP4 Video',
        b'\x00\x00\x00\x18\x66\x74\x79\x70': 'MP4 Video',
        b'\x52\x49\x46\x46': 'RIFF (AVI/WAV)',
        b'\x53\x51\x4C\x69\x74\x65': 'SQLite Database',
    }
    
    for sig, file_type in signatures.items():
        if header.startswith(sig):
            return file_type
    
    # Check for text
    try:
        header.decode('utf-8')
        if header.startswith(b'#!'):
            return 'Script'
        elif header.startswith(b'<?xml'):
            return 'XML Document'
        elif header.startswith(b'<html') or header.startswith(b'<!DOCTYPE'):
            return 'HTML Document'
        return 'Text File'
    except:
        pass
    
    return 'Unknown'

def analyze_file(filepath, hash_algorithms=['md5', 'sha1', 'sha256']):
    """Full file analysis"""
    result = {
        'metadata': get_file_metadata(filepath),
    }
    
    if result['metadata'].get('is_file'):
        result['hashes'] = get_file_hashes(filepath, hash_algorithms)
    
    return result

def main():
    parser = argparse.ArgumentParser(description="File metadata and hash calculator")
    parser.add_argument("files", nargs='+', help="Files to analyze")
    parser.add_argument("--hashes", default="md5,sha1,sha256", help="Hash algorithms (comma-separated)")
    parser.add_argument("--no-hash", action="store_true", help="Skip hash calculation")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    algorithms = [] if args.no_hash else args.hashes.split(',')
    
    results = []
    for filepath in args.files:
        print(f"[*] Analyzing: {filepath}", file=sys.stderr)
        result = analyze_file(filepath, algorithms)
        results.append(result)
    
    if args.json:
        output = json.dumps(results, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        for r in results:
            meta = r.get('metadata', {})
            
            print(f"\n{'='*60}")
            print(f"File: {meta.get('name', 'Unknown')}")
            print('='*60)
            
            print(f"Path: {meta.get('path')}")
            print(f"Size: {meta.get('size_human')} ({meta.get('size_bytes')} bytes)")
            print(f"Type: {meta.get('file_type', 'Unknown')}")
            
            print(f"\nTimestamps:")
            print(f"  Created:  {meta.get('created')}")
            print(f"  Modified: {meta.get('modified')}")
            print(f"  Accessed: {meta.get('accessed')}")
            
            if r.get('hashes'):
                print(f"\nHashes:")
                for alg, h in r['hashes'].items():
                    if alg != 'error':
                        print(f"  {alg.upper()}: {h}")

if __name__ == "__main__":
    main()
