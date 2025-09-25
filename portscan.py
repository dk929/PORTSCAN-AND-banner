#!/usr/bin/env python3
# portscan.py - simple multi-threaded TCP connect scanner + banner grabber
import socket, threading, json, csv, argparse, time

# worker thread
def scan_port(target, port, timeout, results):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        conn = s.connect_ex((target, port))
        if conn == 0:
            # open
            banner = ""
            try:
                s.sendall(b"\r\n")
                banner = s.recv(1024).decode(errors="ignore").strip()
            except:
                banner = ""
            results.append({"port": port, "state": "open", "banner": banner})
        s.close()
    except Exception as e:
        # ignore network errors
        pass

def run_scan(target, ports, threads=100, timeout=1.0):
    results = []
    port_list = ports
    lock = threading.Lock()
    def worker():
        while True:
            lock.acquire()
            if len(port_list) == 0:
                lock.release()
                return
            p = port_list.pop()
            lock.release()
            scan_port(target, p, timeout, results)

    th = []
    for i in range(threads):
        t = threading.Thread(target=worker)
        t.daemon = True
        t.start()
        th.append(t)
    for t in th:
        t.join()
    return results

def save_results(results, target):
    ts = int(time.time())
    json_name = f"scan_{target}_{ts}.json"
    csv_name = f"scan_{target}_{ts}.csv"
    with open(json_name, "w") as jf:
        json.dump(results, jf, indent=2)
    with open(csv_name, "w", newline="") as cf:
        writer = csv.DictWriter(cf, fieldnames=["port","state","banner"])
        writer.writeheader()
        for r in results:
            writer.writerow(r)
    print(f"[+] Results saved: {json_name} , {csv_name}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simple threaded port scanner + banner grabber")
    parser.add_argument("target", help="target IP or hostname")
    parser.add_argument("-p", "--ports", help="ports or range e.g. 22,80,443 or 1-1024", default="1-1024")
    parser.add_argument("-t", "--threads", help="number of threads", type=int, default=200)
    parser.add_argument("-to", "--timeout", help="socket timeout seconds", type=float, default=0.8)
    args = parser.parse_args()

    # parse ports
    port_spec = args.ports
    port_list = []
    for part in port_spec.split(","):
        if "-" in part:
            a,b = part.split("-")
            port_list.extend(range(int(a), int(b)+1))
        else:
            port_list.append(int(part))
    # reverse list so pop is efficient
    port_list.reverse()

    print(f"[+] Scanning {args.target} ports: {args.ports} threads:{args.threads} timeout:{args.timeout}")
    res = run_scan(args.target, port_list, threads=args.threads, timeout=args.timeout)
    res_sorted = sorted(res, key=lambda x: x["port"])
    for r in res_sorted:
        print(f"Port {r['port']:>5} : {r['state']}  Banner: {r['banner'][:80]}")
    save_results(res_sorted, args.target)

