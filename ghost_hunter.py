import pandas as pd
import sys
import os

# Set standard output encoding to UTF-8 to prevent Windows terminal character set issues
if sys.platform.startswith('win'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except AttributeError:
        pass

# Define standard role permissions for orphan detection
ROLE_PERMISSIONS = {
    'HR_Specialist': {'Read_Employee_Records', 'Edit_Employee_Records'},
    'HR_Manager': {'Read_Employee_Records', 'Edit_Employee_Records', 'Approve_Hires', 'Access_HRIS'},
    'Junior_Dev': {'Read_Code', 'Write_Code', 'Deploy_Staging'},
    'Senior_Dev': {'Read_Code', 'Write_Code', 'Deploy_Staging', 'Deploy_Production', 'Admin_Github'},
    'Sales_Rep': {'Read_Leads', 'Edit_Leads'},
    'Sales_Lead': ['Read_Leads', 'Edit_Leads', 'Export_Leads', 'Access_CRM'],
    'Financial_Analyst': {'Read_Invoices', 'Approve_Expenses'},
    'Billing_Admin': {'Read_Invoices', 'Approve_Expenses', 'Admin_Billing', 'Edit_Bank_Details'},
    'Intern': {'Read_Code'}
}

# Ensure ROLE_PERMISSIONS values are sets
ROLE_PERMISSIONS = {k: set(v) for k, v in ROLE_PERMISSIONS.items()}

# ANSI Colors & Styles
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
UNDERLINE = "\033[4m"

# Foreground Colors
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"
WHITE = "\033[37m"

# Bright Foreground Colors
BRIGHT_RED = "\033[91m"
BRIGHT_GREEN = "\033[92m"
BRIGHT_YELLOW = "\033[93m"
BRIGHT_BLUE = "\033[94m"
BRIGHT_CYAN = "\033[96m"
BRIGHT_WHITE = "\033[97m"

def print_banner():
    banner = f"""
{BRIGHT_CYAN}┌──────────────────────────────────────────────────────────────────────────────┐
│                  P R O M O T I O N   G H O S T   H U N T E R                 │
│      SaaS Permission Bloat & Privilege Accumulation Detection Dashboard     │
└──────────────────────────────────────────────────────────────────────────────┘{RESET}"""
    print(banner)

def analyze_permissions(csv_path):
    if not os.path.exists(csv_path):
        print(f"{BRIGHT_RED}Error: Data file '{csv_path}' not found.{RESET}")
        sys.exit(1)
        
    # Read the data
    df = pd.read_csv(csv_path)
    
    # Sort chronologically by Timestamp
    df['Timestamp'] = pd.to_datetime(df['Timestamp'])
    df = df.sort_values(by=['User_ID', 'Timestamp'])
    
    # Group by User_ID
    grouped = df.groupby('User_ID')
    
    ghosts_found = []
    total_users = df['User_ID'].nunique()
    
    for user_id, group in grouped:
        # Convert permissions list to set for each snapshot
        perms_history = []
        for index, row in group.iterrows():
            perms_str = row['Permissions']
            if pd.isna(perms_str) or not perms_str:
                perms_set = set()
            else:
                perms_set = set(perms_str.split(';'))
            perms_history.append((row['Timestamp'].strftime('%Y-%m-%d'), row['Department'], row['Role'], perms_set))
            
        if not perms_history:
            continue
            
        initial_date, initial_dept, initial_role, initial_perms = perms_history[0]
        final_date, final_dept, final_role, final_perms = perms_history[-1]
        
        # Track if any permissions were revoked at any step in the timeline
        revoked_permissions = set()
        for t in range(len(perms_history) - 1):
            prev_perms = perms_history[t][3]
            curr_perms = perms_history[t+1][3]
            revoked_in_step = prev_perms - curr_perms
            revoked_permissions.update(revoked_in_step)
            
        # Calculate permission growth
        initial_count = len(initial_perms)
        final_count = len(final_perms)
        
        if initial_count > 0:
            growth_pct = ((final_count - initial_count) / initial_count) * 100
        else:
            growth_pct = 100.0 if final_count > 0 else 0.0
            
        has_revokes = len(revoked_permissions) > 0
        
        # Criteria: Growth > 50% AND no permissions ever revoked
        if growth_pct > 50.0 and not has_revokes:
            # Detect orphaned/bloated permissions for current role
            standard_role_perms = ROLE_PERMISSIONS.get(final_role, set())
            orphaned_perms = final_perms - standard_role_perms
            
            ghosts_found.append({
                'User_ID': user_id,
                'Initial_Role': initial_role,
                'Initial_Dept': initial_dept,
                'Final_Role': final_role,
                'Final_Dept': final_dept,
                'Initial_Count': initial_count,
                'Final_Count': final_count,
                'Growth_Pct': growth_pct,
                'Timeline': perms_history,
                'Orphaned_Perms': orphaned_perms,
                'Standard_Perms': standard_role_perms,
                'Final_Perms': final_perms
            })
            
    # Print Executive Summary
    print(f"\n{BOLD}{WHITE}=== AUDIT SUMMARY ==={RESET}")
    print(f"Dataset Analyzed:  {CYAN}{csv_path}{RESET}")
    print(f"Total Users:       {WHITE}{total_users}{RESET}")
    
    ghosts_count = len(ghosts_found)
    safety_rate = ((total_users - ghosts_count) / total_users) * 100
    
    if ghosts_count > 0:
        print(f"Ghost Users:       {BRIGHT_RED}{BOLD}{ghosts_count}{RESET} / {total_users} flagged ({BRIGHT_RED}{ghosts_count/total_users*100:.1f}% bloat rate{RESET})")
        print(f"Safety Status:     {BRIGHT_YELLOW}WARNING: Privileged Accumulation Detected{RESET} (Safety Rate: {BRIGHT_GREEN}{safety_rate:.1f}%{RESET})")
    else:
        print(f"Ghost Users:       {BRIGHT_GREEN}0{RESET} flagged")
        print(f"Safety Status:     {BRIGHT_GREEN}SECURE: No Permission Accumulation Found{RESET} (Safety Rate: {BRIGHT_GREEN}100.0%{RESET})")
        
    print("=" * 80)
    
    if ghosts_found:
        print(f"\n{BRIGHT_RED}{BOLD}⚠️  DETAILED THREAT AUDIT REPORTS FOR FLAGGED GHOST USERS:{RESET}\n")
        
        for idx, g in enumerate(ghosts_found, 1):
            user_id = g['User_ID']
            print(f"{BRIGHT_RED}GHOST TARGET #{idx}: {BOLD}{user_id}{RESET}")
            print(f"  {BOLD}Status:{RESET}            {BRIGHT_RED}CRITICAL PRIVILEGE ACCUMULATION{RESET}")
            print(f"  {BOLD}Department Change:{RESET} {YELLOW}{g['Initial_Dept']}{RESET} -> {BRIGHT_GREEN}{g['Final_Dept']}{RESET}")
            print(f"  {BOLD}Role Promotion:{RESET}   {YELLOW}{g['Initial_Role']}{RESET} -> {BRIGHT_GREEN}{g['Final_Role']}{RESET}")
            print(f"  {BOLD}Perms Growth:{RESET}     {BRIGHT_RED}{g['Initial_Count']}{RESET} to {BRIGHT_GREEN}{g['Final_Count']} permissions{RESET} ({BRIGHT_RED}{g['Growth_Pct']+.001:+.1f}%{RESET}) [0 Revoked]")
            
            # Print Timeline
            print(f"\n  {UNDERLINE}Privilege Timeline:{RESET}")
            print(f"  ┌────────────┬──────────────┬───────────────────┬─────────────┐")
            print(f"  │ Date       │ Department   │ Role              │ Perms Count │")
            print(f"  ├────────────┼──────────────┼───────────────────┼─────────────┤")
            for t_date, t_dept, t_role, t_perms in g['Timeline']:
                curr_marker = f"{DIM} (Current){RESET}" if t_date == g['Timeline'][-1][0] else ""
                print(f"  │ {t_date:<10} │ {t_dept:<12} │ {t_role:<17} │ {len(t_perms):<11}│{curr_marker}")
            print(f"  └────────────┴──────────────┴───────────────────┴─────────────┘")
            
            # Print Standard vs Orphaned Permissions
            print(f"\n  {UNDERLINE}Permission Audit Details:{RESET}")
            
            # Standard Active
            standard_active = g['Final_Perms'] & g['Standard_Perms']
            print(f"    {BRIGHT_GREEN}✔ Standard Active Access ({len(standard_active)}):{RESET}")
            for p in sorted(standard_active):
                print(f"      - {p}")
                
            # Bloated/Orphaned
            orphaned = g['Orphaned_Perms']
            if orphaned:
                print(f"    {BRIGHT_RED}✘ Bloated / Orphaned Access ({len(orphaned)}):{RESET}")
                for p in sorted(orphaned):
                    # Try to infer what role/dept this belonged to
                    origin_role = "Unknown"
                    for r, r_perms in ROLE_PERMISSIONS.items():
                        if p in r_perms:
                            origin_role = r
                            break
                    print(f"      - {BRIGHT_RED}{p:<24}{RESET} {DIM}(Retained from past role: {origin_role}){RESET}")
            else:
                print(f"    {BRIGHT_GREEN}✔ No Orphaned Access (Clean Transition){RESET}")
                
            print(f"\n{DIM}" + "-" * 80 + f"{RESET}\n")
    else:
        print(f"\n{BRIGHT_GREEN}No ghost users detected. All users properly transitioned roles without permission accumulation.{RESET}\n")

if __name__ == '__main__':
    print_banner()
    analyze_permissions('mock_perms_5_years.csv')
