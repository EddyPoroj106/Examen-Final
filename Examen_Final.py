import sys
import struct
import json
import secrets
import math

# rle
def comprimir_rle(texto):
    if not texto:
        return ""

    resultado = []
    contador = 1

    for i in range(1, len(texto)):
        if texto[i] == texto[i-1]:
            contador += 1
        else:
            resultado.append(texto[i-1] + str(contador))
            contador = 1

    resultado.append(texto[-1] + str(contador))

    return " ".join(resultado)

def descomprimir_rle(texto):
    if texto == "":
        return ""
    partes = texto.split()
    resultado = ""

    for parte in partes:
        caracter = parte[0]
        cantidad = int(parte[1:])
        resultado += caracter * cantidad

    return resultado

# fnv-1
FNV_OFFSET_BASIS_64 = 14695981039346656037
FNV_PRIME_64 = 1099511628211
MOD_64 = 1 << 64

def fnv1_64(data_bytes: bytes) -> int:
    h = FNV_OFFSET_BASIS_64
    for b in data_bytes:
        h = (h * FNV_PRIME_64) % MOD_64
        h = h ^ b
    return h  # entero 64-bit

def custom_hash(data):
    serialized = json.dumps(data, sort_keys=True)
    hash_value = 2166136261
    fnv_prime = 16777619

    for char in serialized.encode('utf-8'):
        hash_value = (hash_value * fnv_prime) ^ char

    hash_value = hash_value & 0xFFFFFFFF
    return hash_value  # ahora devuelve el entero 32-bit completo

# rsa
def is_probable_prime(n, rounds=8):
    if n < 2:
        return False
    small_primes = [2,3,5,7,11,13,17,19,23,29]
    for p in small_primes:
        if n % p == 0:
            return n == p
    # descomponer
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2 
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        composite = True
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                composite = False
                break
        if composite:
            return False
    return True

def gen_prime(bits):
    while True:
        p = secrets.randbits(bits) | (1 << (bits-1)) | 1
        if is_probable_prime(p):
            return p

def egcd(a, b):
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def modinv(a, m):
    g, x, y = egcd(a, m)
    if g != 1:
        raise ValueError("No existe")
    return x % m

def generar_claves_rsa(bits=1024):
    p = gen_prime(bits // 2)
    q = gen_prime(bits // 2)
    while q == p:
        q = gen_prime(bits // 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    if math.gcd(e, phi) != 1:
        e = 3
        while math.gcd(e, phi) != 1:
            e += 2
    d = modinv(e, phi)
    return {'p': p, 'q': q, 'n': n, 'e': e, 'd': d}

def rsa_sign_int(m_int, d, n):
    return pow(m_int, d, n)

def rsa_verify_int(sig_int, e, n):
    return pow(sig_int, e, n)

def to_hex(i):
    return hex(i)[2:]


def prompt(msg="> "):
    try:
        return input(msg)
    except KeyboardInterrupt:
        print("\nSaliendo.")
        sys.exit(0)

def main():
    mensaje = None
    mensaje_bytes = None
    hash_fnv64 = None
    hash_custom32 = None
    comprimido_rle = None
    tamanos = None  
    claves = None
    firma = None
    sobre_envio = None  

    while True:
        print("\n--- Menu ---")
        print("1) Ingresar mensaje")
        print("2) Calcular hash FNV-1")
        print("3) Comprimir mensaje (RLE)")
        print("4) Generar claves")
        print("5) Enviar")
        print("6) Descomprimir y verificar ")
        print("7) Mostrar estado actual")
        print("8) Salir")
        opt = prompt("Ingrese una opcion: ").strip()

        if opt == "1":
            mensaje = prompt("Ingresa el mensaje de texto: ")
            mensaje_bytes = mensaje.encode('utf-8')
            hash_fnv64 = None
            hash_custom32 = None
            comprimido_rle = None
            firma = None
            sobre_envio = None
            print("Mensaje ingresado")
        elif opt == "2":
            if mensaje_bytes is None:
                print("debe ingresar un mensaje")
                continue
            h64 = fnv1_64(mensaje_bytes)
            h32 = custom_hash(mensaje)
            hash_fnv64 = h64
            hash_custom32 = h32
            print(f"Hash FNV-1: 0x{h64:016x}  (decimal: {h64})")
            print(f"Hash custom: 0x{h32:08x}  (decimal: {h32})")
        elif opt == "3":
            if mensaje is None:
                print("debe ingresar un mensaje")
                continue
            comprimido_rle = comprimir_rle(mensaje)
            orig_size = len(mensaje.encode('utf-8'))
            comp_size = len(comprimido_rle.encode('utf-8'))
            tamanos = (orig_size, comp_size)
            print("Compresión RLE realizada")
            print(f"Tamaño original (bytes): {orig_size}")
            print(f"Tamaño comprimido RLE (bytes): {comp_size}")
            ratio = comp_size / orig_size if orig_size > 0 else float('inf')
            print(f"Ratio comprimido: {ratio:.3f}")
        elif opt == "4":
            if hash_fnv64 is None:
                print("debe calcular el hash")
                continue
    
            claves = generar_claves_rsa(1024)
            print("Claves generadas:")
            print(f"Clave publica (n,e): n=0x{to_hex(claves['n'])}, e={claves['e']}")
            print(f"Clave privada d: d=0x{to_hex(claves['d'])}")
            # firmar: firmamos el hash FNV-1 64-bit (módulo n)
            m_int = hash_fnv64 % claves['n']
            sig = rsa_sign_int(m_int, claves['d'], claves['n'])
            firma = sig
            print(f"Firma (decimal): {sig}")
            print(f"Firma (hex): 0x{to_hex(sig)}")
        elif opt == "5":
            if comprimido_rle is None:
                print("debe comprimir el mensaje")
                continue
            if firma is None or claves is None:
                print("debe firmar el hash")
                continue
            sobre_envio = {
                'payload': comprimido_rle,
                'firma': firma,
                'publica': {'n': claves['n'], 'e': claves['e']}
            }
            print("Envio")
        elif opt == "6":
            if sobre_envio is None:
                print("No hay envio")
                continue
            payload = sobre_envio['payload']
            firma_rec = sobre_envio['firma']
            publica = sobre_envio['publica']
            try:
                mensaje_desc = descomprimir_rle(payload)
            except Exception as ex:
                print("Error al descomprimir:", ex)
                continue
            print("Mensaje descomprimido")
            h_nuevo = fnv1_64(mensaje_desc.encode('utf-8'))
            print(f"Hash recalculado (receptor) FNV-1 64-bit: 0x{h_nuevo:016x}")
            m_from_sig = rsa_verify_int(firma_rec, publica['e'], publica['n'])
            esperado = h_nuevo % publica['n']
            print(f"Valor recuperado desde la firma: 0x{m_from_sig:x}")

            print(f"Hash esperado: 0x{esperado:x}")
            if m_from_sig == esperado:
                print("\nMensaje auténtico y no modificado (firma válida)")
            else:
                print("\nMensaje alterado o firma inválida")
        elif opt == "7":
            print("--- Estado actual ---")
            print(f"Mensaje original: {mensaje!s}")
            if hash_fnv64 is not None:
                print(f"Hash FNV-1 64-bit: 0x{hash_fnv64:016x}")
            if hash_custom32 is not None:
                print(f"Hash custom 32-bit: 0x{hash_custom32:08x}")
            if tamanos is not None:
                print(f"Tamaños: {tamanos}")
            if claves is not None:
                print(f"Clave pública: n=0x{to_hex(claves['n'])}, e={claves['e']}")
                print(f"Clave privada d: d=0x{to_hex(claves['d'])} (mostrar con cuidado)")
            if firma is not None:
                print(f"Firma: 0x{to_hex(firma)}")
            if sobre_envio is not None:
                print("hay envío")
        elif opt == "0":
            print("Ha salido del programa")
            break
        else:
            print("opcion no valida")

if __name__ == "__main__":
    main()
