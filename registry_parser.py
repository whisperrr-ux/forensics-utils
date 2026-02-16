#!/usr/bin/env python3
"""
registry_parser.py - Windows Registry analyzer

Analyzes registry hives for forensically interesting keys.

Author: ByteCreeper

Note: Can analyze offline registry hives or live registry (Windows only).
"""

import argparse
import sys
import json
import os
from datetime import datetime

# Forensically interesting registry keys
INTERESTING_KEYS = {
    'Run': [
        r'SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        r'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    ],
    'Services': [
        r'SYSTEM\CurrentControlSet\Services',
    ],
    'UserAssist': [
        r'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist',
    ],
    'RecentDocs': [
        r'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs',
    ],
    'TypedPaths': [
        r'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths',
    ],
    'MountPoints': [
        r'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2',
    ],
    'NetworkList': [
        r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles',
    ],
    'Uninstall': [
        r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    ],
}

def query_registry_live(key_path, hive='HKLM'):
    """Query live registry on Windows"""
    if sys.platform != 'win32':
        return None
    
    import subprocess
    
    full_path = f"{hive}\\{key_path}"
    
    try:
        result = subprocess.run(
            ['reg', 'query', full_path, '/s'],
            capture_output=True,
            text=True,
            timeout=30
        )
        return result.stdout
    except Exception as e:
        return None

def parse_reg_output(output):
    """Parse reg query output"""
    entries = []
    current_key = None
    
    for line in output.split('\n'):
        line = line.strip()
        
        if not line:
            continue
        
        if line.startswith('HKEY_'):
            current_key = line
        elif '    ' in line or '\t' in line:
            parts = line.split(None, 2)
            if len(parts) >= 3:
                entries.append({
                    'key': current_key,
                    'name': parts[0],
                    'type': parts[1],
                    'value': parts[2]
                })
    
    return entries

def analyze_run_keys():
    """Analyze autorun registry keys"""
    results = []
    
    hives = ['HKLM', 'HKCU']
    
    for hive in hives:
        for key_path in INTERESTING_KEYS['Run']:
            output = query_registry_live(key_path, hive)
            if output:
                entries = parse_reg_output(output)
                for entry in entries:
                    results.append({
                        'category': 'Autorun',
                        'hive': hive,
                        **entry
                    })
    
    return results

def analyze_services():
    """Analyze services"""
    results = []
    
    output = query_registry_live(r'SYSTEM\CurrentControlSet\Services', 'HKLM')
    if output:
        current_service = None
        service_data = {}
        
        for line in output.split('\n'):
            line = line.strip()
            
            if line.startswith('HKEY_'):
                if current_service and service_data:
                    results.append({
                        'category': 'Service',
                        'name': current_service,
                        **service_data
                    })
                current_service = line.split('\\')[-1]
                service_data = {}
            elif '    ' in line or '\t' in line:
                parts = line.split(None, 2)
                if len(parts) >= 3:
                    name = parts[0].lower()
                    if name in ['start', 'type', 'imagepath', 'displayname']:
                        service_data[name] = parts[2]
    
    return results

def analyze_mounted_devices():
    """Analyze mounted devices"""
    results = []
    
    output = query_registry_live(r'SYSTEM\MountedDevices', 'HKLM')
    if output:
        entries = parse_reg_output(output)
        for entry in entries:
            if entry['name'].startswith('\\DosDevices'):
                results.append({
                    'category': 'MountedDevice',
                    'drive': entry['name'].replace('\\DosDevices\\', ''),
                    'data': entry['value'][:100] if entry['value'] else ''
                })
    
    return results

def analyze_usb_history():
    """Analyze USB device history"""
    results = []
    
    output = query_registry_live(r'SYSTEM\CurrentControlSet\Enum\USBSTOR', 'HKLM')
    if output:
        for line in output.split('\n'):
            if 'HKEY_' in line and 'USBSTOR' in line:
                parts = line.split('\\')
                if len(parts) > 6:
                    results.append({
                        'category': 'USBDevice',
                        'device': '\\'.join(parts[-2:])
                    })
    
    return results

def full_analysis():
    """Perform full registry analysis"""
    if sys.platform != 'win32':
        return {'error': 'Live registry analysis requires Windows'}
    
    results = {
        'autoruns': analyze_run_keys(),
        'services': analyze_services()[:50],  # Limit services
        'mounted_devices': analyze_mounted_devices(),
        'usb_history': analyze_usb_history(),
    }
    
    return results

def print_results(results):
    print(f"\n{'='*60}")
    print("Registry Analysis")
    print('='*60)
    
    if results.get('autoruns'):
        print(f"\n[Autorun Entries] ({len(results['autoruns'])})")
        for entry in results['autoruns'][:20]:
            print(f"  [{entry.get('hive', '')}] {entry.get('name', '')}")
            print(f"    {entry.get('value', '')[:80]}")
    
    if results.get('usb_history'):
        print(f"\n[USB History] ({len(results['usb_history'])})")
        for entry in results['usb_history'][:15]:
            print(f"  {entry.get('device', '')}")
    
    if results.get('mounted_devices'):
        print(f"\n[Mounted Devices] ({len(results['mounted_devices'])})")
        for entry in results['mounted_devices'][:10]:
            print(f"  {entry.get('drive', '')}")
    
    if results.get('services'):
        auto_services = [s for s in results['services'] if s.get('start') in ['0x2', '2']]
        print(f"\n[Auto-Start Services] ({len(auto_services)})")
        for entry in auto_services[:15]:
            print(f"  {entry.get('name', '')}: {entry.get('imagepath', '')[:60]}")

def main():
    parser = argparse.ArgumentParser(description="Windows Registry analyzer")
    parser.add_argument("--autoruns", action="store_true", help="Analyze autorun keys only")
    parser.add_argument("--services", action="store_true", help="Analyze services only")
    parser.add_argument("--usb", action="store_true", help="Analyze USB history only")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    if sys.platform != 'win32':
        print("[!] Live registry analysis requires Windows", file=sys.stderr)
        sys.exit(1)
    
    print("[*] Analyzing registry...", file=sys.stderr)
    results = full_analysis()
    
    if args.json:
        output = json.dumps(results, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        print_results(results)

if __name__ == "__main__":
    main()
