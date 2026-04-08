import pandas as pd
import numpy as np
import os

def generate_synthetic_data(num_samples=5000, output_path='data/network_traffic.csv'):
    """
    Generates synthetic network traffic data for IDS training.
    """
    np.random.seed(42)
    
    # Feature names based on NSL-KDD
    features = [
        'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 
        'dst_bytes', 'land', 'wrong_fragment', 'urgent', 'hot', 
        'num_failed_logins', 'logged_in', 'num_compromised', 'root_shell',
        'su_attempted', 'num_root', 'num_file_creations', 'num_shells',
        'num_access_files', 'num_outbound_cmds', 'is_host_login',
        'is_guest_login', 'count', 'srv_count', 'serror_rate',
        'srv_serror_rate', 'rerror_rate', 'srv_rerror_rate', 'same_srv_rate',
        'diff_srv_rate', 'srv_diff_host_rate', 'dst_host_count',
        'dst_host_srv_count', 'dst_host_same_srv_rate', 'dst_host_diff_srv_rate',
        'dst_host_same_src_port_rate', 'dst_host_srv_diff_host_rate',
        'dst_host_serror_rate', 'dst_host_srv_serror_rate',
        'dst_host_rerror_rate', 'dst_host_srv_rerror_rate'
    ]
    
    data = []
    
    # Protocol types: 0: tcp, 1: udp, 2: icmp
    protocols = ['tcp', 'udp', 'icmp']
    # Services: simplified list
    services = ['http', 'smtp', 'finger', 'domain_u', 'auth', 'telnet', 'ftp', 'eco_i', 'ntp_u', 'ecr_i', 'other', 'private', 'pop_3', 'ftp_data']
    # Flags: simplified list
    flags = ['SF', 'S1', 'REJ', 'S2', 'S0', 'S3', 'RSTO', 'RSTR', 'RSTOS0', 'OTH', 'SH']
    
    for _ in range(num_samples):
        # Label: 0 for normal, 1 for intrusion
        is_intrusion = np.random.choice([0, 1], p=[0.8, 0.2])
        
        sample = {
            'duration': np.random.exponential(scale=0.1) if not is_intrusion else np.random.exponential(scale=10),
            'protocol_type': np.random.choice(protocols),
            'service': np.random.choice(services),
            'flag': np.random.choice(flags),
            'src_bytes': np.random.randint(100, 1000) if not is_intrusion else np.random.randint(10000, 100000),
            'dst_bytes': np.random.randint(100, 1000) if not is_intrusion else np.random.randint(10000, 100000),
            'land': 0,
            'wrong_fragment': 0 if not is_intrusion else np.random.choice([0, 3], p=[0.9, 0.1]),
            'urgent': 0,
            'hot': 0 if not is_intrusion else np.random.randint(0, 5),
            'num_failed_logins': 0 if not is_intrusion else np.random.randint(0, 3),
            'logged_in': np.random.choice([0, 1]),
            'num_compromised': 0 if not is_intrusion else np.random.randint(0, 2),
            'root_shell': 0,
            'su_attempted': 0,
            'num_root': 0,
            'num_file_creations': 0,
            'num_shells': 0,
            'num_access_files': 0,
            'num_outbound_cmds': 0,
            'is_host_login': 0,
            'is_guest_login': 0,
            'count': np.random.randint(1, 10) if not is_intrusion else np.random.randint(10, 500),
            'srv_count': np.random.randint(1, 10),
            'serror_rate': 0.0 if not is_intrusion else np.random.random(),
            'srv_serror_rate': 0.0,
            'rerror_rate': 0.0,
            'srv_rerror_rate': 0.0,
            'same_srv_rate': 1.0 if not is_intrusion else np.random.random(),
            'diff_srv_rate': 0.0 if not is_intrusion else np.random.random(),
            'srv_diff_host_rate': 0.0,
            'dst_host_count': np.random.randint(1, 255),
            'dst_host_srv_count': np.random.randint(1, 255),
            'dst_host_same_srv_rate': np.random.random(),
            'dst_host_diff_srv_rate': np.random.random(),
            'dst_host_same_src_port_rate': np.random.random(),
            'dst_host_srv_diff_host_rate': np.random.random(),
            'dst_host_serror_rate': 0.0 if not is_intrusion else np.random.random(),
            'dst_host_srv_serror_rate': 0.0,
            'dst_host_rerror_rate': 0.0,
            'dst_host_srv_rerror_rate': 0.0,
            'label': 'normal' if is_intrusion == 0 else 'intrusion'
        }
        data.append(sample)
    
    df = pd.DataFrame(data)
    
    # Create data directory if it doesn't exist
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    df.to_csv(output_path, index=False)
    print(f"Generated {num_samples} samples at {output_path}")

if __name__ == "__main__":
    generate_synthetic_data()
