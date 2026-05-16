import math

p = int(input("Enter prime p: "))
q = int(input("Enter prime q: "))

n = p * q
phi = (p - 1) * (q - 1)

def find_e(phi):
    for e in range(2, phi):
        if math.gcd(e, phi) == 1:
            return e

def mod_inverse(e, phi):
    for d in range(1, phi):
        if (e * d) % phi == 1:
            return d

e = find_e(phi)
d = mod_inverse(e, phi)

print("\n--- Keys ---")
print("Public Key (e, n):", (e, n))
print("Private Key (d, n):", (d, n))

message = int(input("\nEnter message (number < n): "))

cipher = pow(message, e, n)
print("Encrypted message:", cipher)

decrypted = pow(cipher, d, n)
print("Decrypted message:", decrypted)