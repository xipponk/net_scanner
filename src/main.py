# src/main.py

from scapy.all import ARP, Ether, srp

def scan(ip):
    arp = ARP(pdst=ip)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether/arp
    result = srp(packet, timeout=2, verbose=0)[0]

    clients_list = []
    for sent, received in result:
        client_dict = {"ip": received.psrc, "mac": received.hwsrc}
        clients_list.append(client_dict)
    
    return clients_list

def display_result(results):
    print("IP\t\tMAC Address\n-----------------------------------------")
    for client in results:
        print("{}\t{}".format(client["ip"], client["mac"]))

def main():
    target_ip = "192.168.1.1/24"  # Example IP range
    scanned_hosts = scan(target_ip)
    display_result(scanned_hosts)

if __name__ == "__main__":
    main()
