import socket
import hashlib
import hmac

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
print('[MS] Подключение к BSS...')
s.connect(('127.0.0.1', 9999))
rand = s.recv(16)
print(f'[MS] RAND получен: {rand.hex()}')
sres, kc = a3_a8(Ki, rand)
print(f'[MS] A3/A8: SRES={sres.hex()}, Kc={kc.hex()}')
s.send(sres)
print('[MS] SRES отправлен (аутентификация)')
recv_enc = s.recv(1024)
recv_plain = a5(kc, recv_enc)
print(f'[MS] Расшифровано от BSS: "{recv_plain.decode()}" (cipher: {recv_enc.hex()})')
plain = b'Hello from MS'
enc = a5(kc, plain)
print(f'[MS] Шифрование A5: "{plain.decode()}" -> {enc.hex()}')
s.send(enc)
s.close()
