import pandas as pd
import re
import os

STANDALONE_PII_PATTERNS = {
    "phone": re.compile(r'(?<!\d)(\d{10})(?!\d)'),
    "aadhar": re.compile(r'(?<!\d)(\d{4}\s?\d{4}\s?\d{4})(?!\d)'),
    "passport": re.compile(r'\b([A-PR-WY][0-9]{7})\b', re.IGNORECASE),
    "upi": re.compile(r'\b[\w.-]+@\w+\b')
}
COMBINATORIAL_PII_PATTERNS = {
    "name": re.compile(r'\b([A-Z][a-z]+ [A-Z][a-z]+)\b'),
    "email": re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+'),
    "address": re.compile(r"\d+ .+, .+, \d{6}"),
    "ip": re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
    "device_id": re.compile(r'\b[a-f0-9]{16,}\b')
}

def mask_value(val, typ):
    if typ == "phone":
        return re.sub(r'(\d{2})\d{6}(\d{2})', r'\1XXXXXX\2', val)
    if typ == "aadhar":
        return "[REDACTED_PII]"
    if typ == "passport":
        return "[REDACTED_PII]"
    if typ == "upi":
        return "[REDACTED_PII]"
    if typ == "email":
        return "[REDACTED_PII]"
    if typ == "address":
        return "[REDACTED_PII]"
    if typ == "ip":
        return "[REDACTED_PII]"
    if typ == "device_id":
        return "[REDACTED_PII]"
    if typ == "name":
        return "[REDACTED_PII]"
    return val

def detect_and_redact_pii(row):
    standalone_found = False
    row_masked = row.copy()
    for col, val in row.items():
        for typ, pattern in STANDALONE_PII_PATTERNS.items():
            if pd.notnull(val) and (pattern.fullmatch(str(val).replace(" ", "")) or pattern.search(str(val))):
                standalone_found = True
                row_masked[col] = mask_value(str(val), typ)
    found_b_types = []
    for col, val in row.items():
        for typ, pattern in COMBINATORIAL_PII_PATTERNS.items():
            if pd.notnull(val) and (pattern.fullmatch(str(val)) or pattern.search(str(val))):
                found_b_types.append((col, typ, val))
    if len({b[1] for b in found_b_types}) >= 2:
        for col, typ, val in found_b_types:
            row_masked[col] = mask_value(str(val), typ)
        combinatorial_found = True
    else:
        combinatorial_found = False
    is_pii = standalone_found or combinatorial_found
    return row_masked, is_pii

def process_csv(input_path, output_path):
    df = pd.read_csv(input_path)
    masked_rows = []
    is_pii_flags = []
    for idx, row in df.iterrows():
        row_masked, is_pii = detect_and_redact_pii(row)
        masked_rows.append(row_masked)
        is_pii_flags.append(is_pii)
    result_df = pd.DataFrame(masked_rows)
    result_df['is_pii'] = is_pii_flags
    result_df.to_csv(output_path, index=False)
    print(f"PII redacted CSV written to: {output_path}")

if __name__ == "__main__":
    input_file = input("Enter the path to your input CSV file: ").strip()
    while not os.path.isfile(input_file):
        print("File does not exist. Please enter a valid filename.")
        input_file = input("Enter the path to your input CSV file: ").strip()
    output_file = input("Enter the path to save the output CSV file: ").strip()
    process_csv(input_file, output_file)
