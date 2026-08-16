import time
import random

LOG_FILE = "access.log"

IP_POOL = ["192.168.1.10", "192.168.1.15", "10.0.0.45", "172.16.0.88"]
ATTACKER_IPS = ["185.220.101.5", "45.154.255.8"]

NORMAL_PATHS = ["/home", "/about", "/products", "/contact", "/login"]
SQLI_PATHS = [
    "/login?user=' OR '1'='1",
    "/products?id=1 UNION SELECT null,username,password FROM users--",
    "/api/item?id=10; DROP TABLE users--"
]

def generate_log_line():
    # 80% normal traffic, 20% attack traffic
    if random.random() < 0.8:
        ip = random.choice(IP_POOL)
        path = random.choice(NORMAL_PATHS)
        status = 200 if path != "/login" else random.choice([200, 401])
    else:
        ip = random.choice(ATTACKER_IPS)
        if random.random() < 0.5:
            path = random.choice(SQLI_PATHS)  # SQL Injection
            status = 403
        else:
            path = "/login"  # Brute Force Attack
            status = 401

    timestamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{timestamp}] "GET {path} HTTP/1.1" {status} {random.randint(200, 3000)}\n'

def build_initial_log(lines=100):
    with open(LOG_FILE, "w") as f:
        for _ in range(lines):
            f.write(generate_log_line())
    print(f" Generated {lines} sample logs in '{LOG_FILE}'")

if __name__ == "__main__":
    build_initial_log(100)