import os

def saludar():
    nombre = "Luis"
    print(f"Hola, {nombre}")

# Prácticas correctas de variables
api_key = os.getenv("API_KEY") 

if __name__ == "__main__":
    saludar()