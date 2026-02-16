# Forensics Utilities

Scripts for digital forensics analysis and artifact extraction.

## Scripts

| Script | Description |
|--------|-------------|
| `browser_artifacts.py` | Extract browser history, downloads, bookmarks |
| `prefetch_parser.py` | Parse Windows Prefetch files for execution history |
| `file_metadata.py` | File metadata extraction and hash calculation |
| `registry_parser.py` | Windows Registry analysis for forensic keys |
| `usn_parser.py` | NTFS USN Journal parser (file system changes) |
| `timeline_generator.py` | Create forensic timeline from file system metadata |

## Installation

Most scripts use Python standard library only.

## Usage

### Browser Artifacts
```bash
python browser_artifacts.py
python browser_artifacts.py -b chrome,firefox --json
```

### Prefetch Parser
```bash
python prefetch_parser.py
python prefetch_parser.py -f NOTEPAD.EXE-ABC123.pf
```

### File Metadata
```bash
python file_metadata.py suspicious.exe
python file_metadata.py *.dll --hashes md5,sha256
```

### Registry Parser (Windows)
```bash
python registry_parser.py
python registry_parser.py --autoruns
```

### USN Journal Parser (Windows, Admin Required)
```bash
python usn_parser.py -d C:
python usn_parser.py --json -o usn_data.json
```

### Timeline Generator
```bash
python timeline_generator.py /path/to/analyze
python timeline_generator.py C:\Users --depth 2 --analyze
python timeline_generator.py . -e exe,dll --start 2024-01-01
```

## Platform Notes

- **Browser artifacts:** Works on Windows, Linux, macOS
- **Prefetch:** Windows only (can parse copied .pf files)
- **Registry:** Live analysis requires Windows; offline hives work anywhere
- **USN Journal:** Windows only, requires administrator privileges
- **Timeline:** Cross-platform

## Notes

Some scripts may require elevated privileges. Always obtain proper authorization before analyzing systems.
