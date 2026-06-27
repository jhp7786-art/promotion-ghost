import csv
import random
from datetime import datetime

# Define roles and their standard permissions
ROLE_PERMISSIONS = {
    'HR_Specialist': ['Read_Employee_Records', 'Edit_Employee_Records'],
    'HR_Manager': ['Read_Employee_Records', 'Edit_Employee_Records', 'Approve_Hires', 'Access_HRIS'],
    'Junior_Dev': ['Read_Code', 'Write_Code', 'Deploy_Staging'],
    'Senior_Dev': ['Read_Code', 'Write_Code', 'Deploy_Staging', 'Deploy_Production', 'Admin_Github'],
    'Sales_Rep': ['Read_Leads', 'Edit_Leads'],
    'Sales_Lead': ['Read_Leads', 'Edit_Leads', 'Export_Leads', 'Access_CRM'],
    'Financial_Analyst': ['Read_Invoices', 'Approve_Expenses'],
    'Billing_Admin': ['Read_Invoices', 'Approve_Expenses', 'Admin_Billing', 'Edit_Bank_Details'],
    'Intern': ['Read_Code']
}

DEPARTMENT_MAP = {
    'HR_Specialist': 'HR',
    'HR_Manager': 'HR',
    'Junior_Dev': 'Engineering',
    'Senior_Dev': 'Engineering',
    'Sales_Rep': 'Sales',
    'Sales_Lead': 'Sales',
    'Financial_Analyst': 'Finance',
    'Billing_Admin': 'Finance',
    'Intern': 'Engineering'
}

def generate_data():
    years = [2022, 2023, 2024, 2025, 2026]
    
    # Generate 50 users
    # We will reserve specific IDs for our 3 Ghost users: USR_010, USR_025, USR_042
    ghost_ids = {'USR_010', 'USR_025', 'USR_042'}
    
    # Initialize all users with their starting departments/roles
    user_configs = {}
    
    for i in range(1, 51):
        user_id = f"USR_{i:03d}"
        if user_id in ghost_ids:
            continue
        
        # Select a random starting role
        start_role = random.choice(list(ROLE_PERMISSIONS.keys()))
        user_configs[user_id] = {
            'is_ghost': False,
            'role_history': {2022: start_role}
        }
    
    # Setup Ghost configurations manually to ensure they hit the criteria
    user_configs['USR_010'] = {
        'is_ghost': True,
        'role_history': {
            2022: 'HR_Specialist',
            2023: 'HR_Specialist',
            2024: 'HR_Manager',
            2025: 'HR_Manager',
            2026: 'Billing_Admin'
        }
    }
    
    user_configs['USR_025'] = {
        'is_ghost': True,
        'role_history': {
            2022: 'Sales_Rep',
            2023: 'Junior_Dev',
            2024: 'Junior_Dev',
            2025: 'Senior_Dev',
            2026: 'Senior_Dev'
        }
    }
    
    user_configs['USR_042'] = {
        'is_ghost': True,
        'role_history': {
            2022: 'Intern',
            2023: 'Junior_Dev',
            2024: 'Senior_Dev',
            2025: 'Billing_Admin',
            2026: 'HR_Manager'
        }
    }
    
    # Generate history for normal users (keep them in their initial role)
    for user_id, config in user_configs.items():
        if config['is_ghost']:
            continue
        
        current_role = config['role_history'][2022]
        for year in years[1:]:
            config['role_history'][year] = current_role

    # Now generate the dataset records
    records = []
    
    for user_id, config in user_configs.items():
        is_ghost = config['is_ghost']
        role_history = config['role_history']
        
        # Track historical permissions for union accumulation if ghost
        accumulated_permissions = set()
        
        for year in years:
            timestamp = f"{year}-01-01"
            role = role_history[year]
            dept = DEPARTMENT_MAP[role]
            role_perms = ROLE_PERMISSIONS[role]
            
            if is_ghost:
                # Accumulate permissions
                accumulated_permissions.update(role_perms)
                perms_list = list(accumulated_permissions)
            else:
                # Standard user: permissions reset to the role's permissions
                # Let's add slight noise (e.g. 5% chance of a temporary permission that is then revoked)
                perms_list = list(role_perms)
                # Maybe add a transient permission in 2023 that gets removed in 2024
                if year == 2023 and random.random() < 0.2:
                    perms_list.append("Temp_Access")
            
            # Format permissions as semicolon separated string
            perms_str = ";".join(sorted(perms_list))
            
            records.append({
                'Timestamp': timestamp,
                'User_ID': user_id,
                'Department': dept,
                'Role': role,
                'Permissions': perms_str
            })
            
    # Write to CSV
    csv_file = 'mock_perms_5_years.csv'
    with open(csv_file, mode='w', newline='') as f:
        fieldnames = ['Timestamp', 'User_ID', 'Department', 'Role', 'Permissions']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in records:
            writer.writerow(r)
            
    print(f"Successfully generated {len(records)} records in {csv_file}")

if __name__ == '__main__':
    generate_data()
