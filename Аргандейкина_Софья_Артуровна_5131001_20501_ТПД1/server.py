import socket
import hashlib
import hmac
import os

Ki = b'secret_key_16b!'

def a3_a8(ki, rand):
    h = hmac.new(ki, rand, hashlib.sha256).digest()
    return h[:4], h[4:12]

def a5(kc, data):
    stream = b''
    for i in range(0, len(data), 32):
        stream += hashlib.sha256(kc + i.to_bytes(4, 'big')).digest()
    return bytes(a ^ b for a, b in zip(data, stream[:len(data)]))

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(('', 9999))
s.listen(1)
print('[BSS] Ожидание MS...')
conn, addr = s.accept()
print(f'[BSS] MS подключена: {addr}')
rand = os.urandom(16)
print(f'[BSS] RAND сгенерирован: {rand.hex()}')
conn.send(rand)
sres, kc = a3_a8(Ki, rand)
print(f'[BSS] A3/A8: SRES={sres.hex()}, Kc={kc.hex()}')
sres_client = conn.recv(4)
if sres_client != sres:
    print('[BSS] Аутентификация не пройдена')
    conn.close()
    exit(1)
print('[BSS] Аутентификация пройдена')
plain = b'Hello from BSS'
enc = a5(kc, plain)
print(f'[BSS] Шифрование A5: "{plain.decode()}" -> {enc.hex()}')
conn.send(enc)
recv_enc = conn.recv(1024)
recv_plain = a5(kc, recv_enc)
print(f'[BSS] Расшифровано от MS: "{recv_plain.decode()}" (cipher: {recv_enc.hex()})')
conn.close()
s.close()
