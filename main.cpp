#include <iostream>
#include <winsock2.h>
#include <windows.h>

#pragma comment(lib, "ws2_32.lib")

struct IPHeader {
    unsigned char ip_header_len : 4;
    unsigned char ip_version : 4;
    unsigned char ip_tos;
    unsigned short ip_total_length;
    unsigned short ip_id;
    unsigned short ip_frag_offset;
    unsigned char ip_ttl;
    unsigned char ip_type;
    unsigned short ip_checksum;
    unsigned int ip_srcaddr;
    unsigned int ip_destaddr;
};

class IrisEngine {
private:
    SOCKET sniffer_socket;
    struct sockaddr_in address;

public:
    IrisEngine(const char* local_ip) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);

        sniffer_socket = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
        
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = inet_addr(local_ip);
        bind(sniffer_socket, (struct sockaddr*)&address, sizeof(address));

        unsigned long flag = 1;
        ioctlsocket(sniffer_socket, SIO_RCVALL, &flag);
    }

    void capture() {
        char* buffer = new char[65536];
        int size;

        while (true) {
            size = recvfrom(sniffer_socket, buffer, 65536, 0, NULL, NULL);
            if (size > 0) {
                IPHeader* iph = (IPHeader*)buffer;
                struct in_addr source, dest;
                source.s_addr = iph->ip_srcaddr;
                dest.s_addr = iph->ip_destaddr;

                std::cout << "[TRAFFIC] " << inet_ntoa(source) << " -> " << inet_ntoa(dest) 
                          << " | Proto: " << (int)iph->ip_type << " | Len: " << ntohs(iph->ip_total_length) << std::endl;
            }
        }
        delete[] buffer;
    }

    ~IrisEngine() {
        closesocket(sniffer_socket);
        WSACleanup();
    }
};

int main() {
    IrisEngine sniffer("192.168.1.100"); // Замени на свой локальный IP
    sniffer.capture();
    return 0;
}
