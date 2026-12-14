
import hashlib
import re
import os
import math
from collections import Counter

import pefile


DANGEROUS_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd",
    ".ps1", ".vbs", ".js", ".scr",
    ".msi", ".hta", ".sys"
}

SUSPICIOUS_PATTERNS = {
    "PowerShell execution": r"powershell\s",
    "Command execution": r"cmd\.exe",
    "Encoded command": r"-encodedcommand",
    "Suspicious download": r"downloadstring|invoke-webrequest",
    "Process injection indicator": r"virtualalloc|writeprocessmemory",
    "Persistence indicator": r"currentversion\\run",
    "Obfuscated script": r"frombase64string"
}

EICAR_SIGNATURE = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


# ---------------- FILE SIGNATURES ----------------

FILE_SIGNATURES = {
    ".pdf": [(b"%PDF-", "PDF")],
    ".png": [(b"\x89PNG\r\n\x1a\n", "PNG")],
    ".jpg": [(b"\xff\xd8\xff", "JPEG")],
    ".jpeg": [(b"\xff\xd8\xff", "JPEG")],
    ".gif": [(b"GIF87a", "GIF"), (b"GIF89a", "GIF")],
    ".zip": [(b"PK\x03\x04", "ZIP")],
    ".exe": [(b"MZ", "Windows Executable")],
    ".dll": [(b"MZ", "Windows Executable")],
    ".sys": [(b"MZ", "Windows Executable")],
    ".docx": [(b"PK\x03\x04", "ZIP-based Office document")],
    ".xlsx": [(b"PK\x03\x04", "ZIP-based Office document")],
    ".pptx": [(b"PK\x03\x04", "ZIP-based Office document")]
}


# ---------------- HASH ----------------

def calculate_hash(file_data):
    return hashlib.sha256(file_data).hexdigest()


# ---------------- ENTROPY ----------------

def calculate_entropy(file_data):

    if not file_data:
        return 0.0

    length = len(file_data)
    frequency = Counter(file_data)

    entropy = 0.0

    for count in frequency.values():

        probability = count / length
        entropy -= probability * math.log2(probability)

    return round(entropy, 4)


# ---------------- SIGNATURE VERIFICATION ----------------

def verify_file_signature(filename, file_data):

    extension = os.path.splitext(filename)[1].lower()

    signatures = FILE_SIGNATURES.get(extension)

    if not signatures:

        return {
            "status": "Not Supported",
            "actual_type": "Unknown",
            "message": "No signature rule available for this extension."
        }

    for magic_bytes, file_type in signatures:

        if file_data.startswith(magic_bytes):

            return {
                "status": "Match",
                "actual_type": file_type,
                "message": "File extension matches its recognized signature."
            }

    return {
        "status": "Mismatch",
        "actual_type": "Unknown or unrecognized",
        "message": "File extension does not match a recognized signature."
    }


# ---------------- PE ANALYSIS ----------------

def analyze_pe_file(filename, file_data):

    result = {
        "is_pe": False,
        "architecture": "Not applicable",
        "sections": [],
        "section_count": 0,
        "imports": [],
        "import_count": 0,
        "warnings": [],
        "error": None
    }

    extension = os.path.splitext(filename)[1].lower()

    # Only inspect Windows executable formats
    if extension not in {".exe", ".dll", ".sys"}:
        return result

    try:

        if not file_data.startswith(b"MZ"):
            result["error"] = "Invalid PE file: MZ signature not found."
            return result

        pe = pefile.PE(data=file_data, fast_load=False)

        # PE identification
        result["is_pe"] = True

        # Architecture
        machine = pe.FILE_HEADER.Machine

        architectures = {
            0x014c: "x86 (32-bit)",
            0x8664: "AMD64 (64-bit)",
            0xAA64: "ARM64",
            0x01c0: "ARM",
            0x01c4: "ARMv7"
        }

        result["architecture"] = architectures.get(
            machine,
            f"Unknown architecture (0x{machine:04X})"
        )

        # Section analysis
        for section in pe.sections:

            section_name = section.Name.rstrip(b"\x00").decode(
                "ascii", errors="replace"
            )

            characteristics = section.Characteristics

            section_info = {
                "name": section_name,
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "executable": bool(characteristics & 0x20000000),
                "readable": bool(characteristics & 0x40000000),
                "writable": bool(characteristics & 0x80000000)
            }

            result["sections"].append(section_info)

        result["section_count"] = len(result["sections"])

        # Basic section warnings
        for section in result["sections"]:

            if section["executable"] and section["writable"]:
                result["warnings"].append(
                    f"Section {section['name']} is both writable and executable."
                )

        # Import analysis
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):

            for entry in pe.DIRECTORY_ENTRY_IMPORT:

                dll_name = entry.dll.decode(
                    "ascii", errors="replace"
                )

                functions = []

                for imported_function in entry.imports:

                    if imported_function.name:

                        function_name = imported_function.name.decode(
                            "ascii", errors="replace"
                        )

                        functions.append(function_name)

                result["imports"].append({
                    "dll": dll_name,
                    "functions": functions
                })

        result["import_count"] = sum(
            len(item["functions"])
            for item in result["imports"]
        )

        # Selected API indicators for defensive review
        suspicious_apis = {
            "VirtualAlloc",
            "WriteProcessMemory",
            "CreateRemoteThread",
            "SetWindowsHookEx",
            "RegSetValueEx"
        }

        imported_names = {
            function
            for item in result["imports"]
            for function in item["functions"]
        }

        for api in suspicious_apis:

            if api in imported_names:

                result["warnings"].append(
                    f"Potentially sensitive Windows API imported: {api}"
                )

        pe.close()

    except pefile.PEFormatError:

        result["error"] = "PE parsing failed: invalid or malformed executable."

    except Exception as error:

        result["error"] = "PE analysis error: " + str(error)

    return result


# ---------------- MAIN FILE ANALYSIS ----------------

def analyze_file(filename, file_data):

    findings = []
    score = 0

    file_hash = calculate_hash(file_data)
    entropy = calculate_entropy(file_data)

    # EICAR detection
    if EICAR_SIGNATURE in file_data:

        findings.append("EICAR Antivirus Test Signature Detected")
        score = 100

    # Extension analysis
    extension = os.path.splitext(filename)[1].lower()

    if extension in DANGEROUS_EXTENSIONS:

        findings.append(
            "Potentially risky extension: " + extension
        )

        score += 20

    # Signature verification
    signature_result = verify_file_signature(
        filename, file_data
    )

    if signature_result["status"] == "Mismatch":

        findings.append(
            "File signature and extension mismatch"
        )

        score += 30

    # Entropy analysis
    if len(file_data) >= 1024:

        if entropy >= 7.2:

            findings.append(
                "High entropy detected - possible packed or encrypted content"
            )

            score += 15

        elif entropy >= 6.0:

            findings.append("Moderate entropy detected")

    # Static pattern analysis
    content = file_data[:2 * 1024 * 1024].decode(
        "latin-1", errors="ignore"
    )

    for name, pattern in SUSPICIOUS_PATTERNS.items():

        if re.search(pattern, content, re.IGNORECASE):

            findings.append(name)
            score += 20

    # PE analysis
    pe_result = analyze_pe_file(filename, file_data)

    for warning in pe_result["warnings"]:

        findings.append("PE Analysis: " + warning)
        score += 15

    score = min(score, 100)

    # Verdict
    if EICAR_SIGNATURE in file_data or score >= 60:

        verdict = "High Risk"

    elif score >= 20:

        verdict = "Suspicious"

    else:

        verdict = "No Indicators Found"

    return {
        "filename": filename,
        "sha256": file_hash,
        "size": len(file_data),
        "score": score,
        "verdict": verdict,
        "entropy": entropy,
        "findings": findings,
        "signature": signature_result,
        "pe_analysis": pe_result
    }
