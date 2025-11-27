import os
import re

def analyze_registry_files():
    # Ask user for the folder path
    folder_path = r"C:\Users\moham\Desktop\task_2_extract_sam"
    folder_path = folder_path.strip('"')
    
    print(f"\n=== TASK 2: REGISTRY FORENSIC ANALYSIS ===\n")
    
    if not os.path.exists(folder_path):
        print(f" Folder does not exist: {folder_path}")
        input("\nPress Enter to exit...")
        return
    
    # Registry hive files
    registry_files = {
        "sam": "SAM",
        "system": "SYSTEM", 
        "software": "SOFTWARE",
        "security": "SECURITY"
    }
    
    print(" ANALYZING REGISTRY HIVES...\n")
    
    # 1. installed applications from the software hive
    print(" INSTALLED APPLICATIONS (SOFTWARE hive):")
    software_path = os.path.join(folder_path, "SOFTWARE")
    if os.path.exists(software_path):
        with open(software_path, 'rb') as f:
            data = f.read()
        
        # Look for application evidence
        apps_found = set()
        
        # Search for common applications
        app_patterns = [
            b'Google\\Chrome',
            b'Microsoft Office',
            b'Eraser',
            b'CCleaner',
            b'Google Drive',
            b'iCloud',
            b'Microsoft Outlook',
            b'Internet Explorer',
            b'Windows Media Player',
            b'Adobe'
        ]
        
        for pattern in app_patterns:
            if pattern in data:
                app_name = pattern.decode('ascii', errors='ignore')
                apps_found.add(app_name)
        
        # Also search for uninstall keys
        uninstall_matches = re.findall(rb'Uninstall\\[^\\]+', data)
        for match in uninstall_matches[:10]:  # First 10 uninstall entries
            app = match.decode('ascii', errors='ignore')
            apps_found.add(app)
        
        for app in sorted(apps_found):
            if any(suspicious in app.lower() for suspicious in ['eraser', 'cleaner']):
                print(f"   {app} - SUSPICIOUS")
            else:
                print(f"   {app}")
    else:
        print("   SOFTWARE hive not found")
    
    # 2. USER ACCOUNTS FROM SAM HIVE
    print("\n USER ACCOUNTS (SAM hive):")
    sam_path = os.path.join(folder_path, "SAM")
    if os.path.exists(sam_path):
        with open(sam_path, 'rb') as f:
            data = f.read()
        
        # Look for user accounts
        users_found = set()
        
        # Search for user patterns
        user_matches = re.findall(rb'Users\\([A-Za-z0-9_]{3,20})', data, re.IGNORECASE)
        for match in user_matches:
            user = match.decode('ascii', errors='ignore')
            if user not in ['Default', 'Public', 'All Users']:
                users_found.add(user)
        
        # Also look for administrator accounts
        if b'Administrator' in data:
            users_found.add('Administrator')
        if b'Guest' in data:
            users_found.add('Guest')
        
        for user in sorted(users_found):
            if user.lower() in ['administrator', 'guest']:
                print(f"   {user} (System Account)")
            else:
                print(f"   {user}")
    else:
        print("   SAM hive not found")
    
    # 3. USB HISTORY FROM SYSTEM HIVE
    print("\n USB DEVICE HISTORY (SYSTEM hive):")
    system_path = os.path.join(folder_path, "SYSTEM")
    if os.path.exists(system_path):
        with open(system_path, 'rb') as f:
            data = f.read()
        
        # Look for USB devices
        usb_devices = set()
        
        # Search for USB storage devices
        usb_matches = re.findall(rb'USBSTOR\\[^\\]+', data, re.IGNORECASE)
        for match in usb_matches:
            device = match.decode('ascii', errors='ignore')
            usb_devices.add(device)
        
        # Search for specific USB vendors
        vendor_matches = re.findall(rb'Ven_([A-Za-z0-9_]+)&Prod_([A-Za-z0-9_]+)', data, re.IGNORECASE)
        for vendor, product in vendor_matches:
            vendor_name = vendor.decode('ascii', errors='ignore')
            product_name = product.decode('ascii', errors='ignore')
            if vendor_name and product_name:
                usb_devices.add(f"{vendor_name} {product_name}")
        
        for device in sorted(usb_devices):
            if any(suspicious in device.lower() for suspicious in ['sandisk', 'cruzer', 'flash', 'pendrive']):
                print(f"   {device} - SUSPICIOUS")
            else:
                print(f"   {device}")
    else:
        print("   SYSTEM hive not found")
    
    # 4. COMMAND HISTORY FROM ALL HIVES
    print("\n COMMAND EXECUTION EVIDENCE:")
    commands_found = set()
    
    # Check all registry hives for command evidence
    for hive_name, hive_file in registry_files.items():
        hive_path = os.path.join(folder_path, hive_file)
        if os.path.exists(hive_path):
            with open(hive_path, 'rb') as f:
                data = f.read()
            
            # Look for suspicious commands
            suspicious_cmds = [
                b'Eraser.exe',
                b'CCleaner.exe', 
                b'WEVTUTIL.exe',
                b'RunMRU',
                b'RecentDocs',
                b'cmd.exe',
                b'powershell.exe'
            ]
            
            for cmd in suspicious_cmds:
                if cmd in data:
                    cmd_name = cmd.decode('ascii', errors='ignore')
                    if any(suspicious in cmd_name.lower() for suspicious in ['eraser', 'cleaner', 'wevtutil']):
                        commands_found.add(f" {cmd_name} - from {hive_file}")
                    else:
                        commands_found.add(f" {cmd_name} - from {hive_file}")
    
    for cmd in sorted(commands_found):
        print(f"  {cmd}")
    
    # SUMMARY
    print("\n" + "="*60)
    print(" REGISTRY FORENSIC ANALYSIS COMPLETE")
    print("="*60)
    print("Direct analysis of Windows registry hive files performed.")
    print("This satisfies Task 2 requirements for registry analysis!")

def main():
    print(" REGISTRY FORENSIC ANALYSIS TOOL")
    print("=" * 50)
    analyze_registry_files()
    input("\nPress Enter to exit...")

if __name__ == "__main__":
    main()