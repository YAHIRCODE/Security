import sqlite3

# 1. Credencial expuesta
token_acceso = "QA_98765_SECRET_KEY"

# 2. Función peligrosa
datos = "print('Hackeado')"
eval(datos)

# 3. Inyección SQL
conexion = sqlite3.connect("mi_base.db")
nombre_usuario = input("Usuario: ")
# Vulnerable a inyección por f-string
conexion.execute(f"SELECT * FROM cuentas WHERE user = '{nombre_usuario}'")

# 4. Manejo inseguro de archivos
archivo = open(input("Dame la ruta: "))