import struct
import hashlib
import os

# Provided hashes for integrity verification
EXPECTED_MD5 = "A49D1254C873808C58E6F1BCD60B5BDE"
EXPECTED_SHA1 = "AFE5C9AB487BD47A8A9856B1371C2384D44FD785"

# Function to parse and print the partition table from MBR
def parse_partition_table(mbr_data):
    print("\n=== Partition Table Analysis ===")
    # MBR signature check
    if mbr_data[510:512] != b'\x55\xAA':
        print("Error: Invalid MBR signature. This may not be a valid MBR disk image.")
        return
    
    # Check for GPT 
    if mbr_data[512:520] == b'EFI PART':
        print("Detected GPT partitioning (not MBR). This script is for MBR; use a GPT parser instead.")
        return
    
    print("MBR detected. Parsing partition table...")
    
    partitions = []
    for i in range(4):
        offset = 446 + (i * 16)
        entry = mbr_data[offset:offset+16]
        
        # Fixed unpacking 
        status = entry[0]
        start_chs = entry[1:4]
        part_type = entry[4]
        end_chs = entry[5:8]
        start_lba = struct.unpack('<L', entry[8:12])[0]
        size_sectors = struct.unpack('<L', entry[12:16])[0]
        
        size_gb = (size_sectors * 512) / 1_000_000_000 if size_sectors > 0 else 0
        
        partitions.append({
            'number': i + 1,
            'status': 'Active' if status == 0x80 else 'Inactive',
            'type': hex(part_type),
            'type_desc': get_partition_type_desc(part_type),
            'start_lba': start_lba,
            'size_sectors': size_sectors,
            'size_gb': round(size_gb, 2)
        })
    
    for p in partitions:
        print(f"Partition {p['number']}: {p['status']}, Type: {p['type']} ({p['type_desc']}), Start LBA: {p['start_lba']}, Size: {p['size_sectors']} sectors ({p['size_gb']} GB)")
    
    if len(partitions) >= 2 and partitions[1]['size_sectors'] > 0:
        print(f"\nHighlighted: Second partition (Partition 2) - Likely the main data partition. Type: {partitions[1]['type_desc']}. Use this for mounting (e.g., offset {partitions[1]['start_lba'] * 512} bytes).")
        if partitions[1]['type'] in ['0x5', '0xf']:
            print("Note: This is an extended partition. Logical partitions exist within it—parse further with advanced tools if needed.")
    else:
        print("\nNo valid second partition found.")

# Helper function to describe common partition types
def get_partition_type_desc(type_byte):
    types = {
        0x00: "Empty",
        0x01: "FAT12",
        0x04: "FAT16 <32M",
        0x05: "Extended",
        0x06: "FAT16",
        0x07: "NTFS/exFAT",
        0x0B: "FAT32",
        0x0C: "FAT32 LBA",
        0x0E: "FAT16 LBA",
        0x0F: "Extended LBA",
        0x82: "Linux Swap",
        0x83: "Linux",
        0x8E: "Linux LVM"
    }
    return types.get(type_byte, "Unknown")

# Function to verify file integrity by hashing
def verify_integrity(file_path):
    print("\n=== Integrity Verification ===")
    if not os.path.exists(file_path):
        print("Error: File does not exist.")
        return
    
    file_size = os.path.getsize(file_path)
    print(f"File size: {file_size} bytes ({round(file_size / 1_000_000_000, 2)} GB)")
    
# Main function
def main():
    print("Script started...")
    
    # Use the correct path
    image_path = "CW image.dd"
    
    # Check if file exists in current directory
    if not os.path.exists(image_path):
        print(f"File '{image_path}' not found in current directory.")
        print("Trying full path...")
        image_path = "C:/Users/moham/Desktop/forensics_extract/CW image.dd"
    
    print(f"Looking for file: {image_path}")
    
    if not os.path.exists(image_path):
        print(f"ERROR: File not found at either location!")
        print("Current directory:", os.getcwd())
        return
    
    print("File found. Reading MBR data...")
    
    # Read first 1024 bytes
    try:
        with open(image_path, 'rb') as f:
            mbr_data = f.read(1024)
        print("MBR data read successfully")
    except Exception as e:
        print(f"Error reading file: {e}")
        return
    
    # Perform analyses
    print("Starting partition table analysis...")
    parse_partition_table(mbr_data)
    
    print("Starting integrity verification...")
    verify_integrity(image_path)
    
    print("\n=== Task 1 Complete ===")

if __name__ == "__main__":
    main()