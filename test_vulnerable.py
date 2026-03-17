import sqlite3

# 1. Credencial expuesta
token_acceso = "QA_98765_SECRET_KEY"

# 2. Función peligrosa
datos = "print('Hackeado')"
eval(datos)
# Simulación de un formulario HTML que recibe datos
usuario_formulario = "admin' OR '1'='1" # Entrada maliciosa
password_formulario = "cualquiera"

# El analizador detectará esta línea como INSEGURA
query = f"SELECT * FROM cuentas WHERE user = '{usuario_formulario}'"

# 3. Inyección SQL
conexion = sqlite3.connect("mi_base.db")
nombre_usuario = input("Usuario: ")
# Vulnerable a inyección por f-string
conexion.execute(f"SELECT * FROM cuentas WHERE user = '{nombre_usuario}'")

# 4. Manejo inseguro de archivos
archivo = open(input("Dame la ruta: "))

conexion.execute(query)