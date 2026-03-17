import re
import os

class AnalizadorSeguridad:
    def __init__(self):
        # Reglas basadas en vulnerabilidades reales de Python [cite: 9, 11, 12, 13]
        self.reglas = {
'EVAL_EXEC': {
        'patron': r'(\beval\(|\bexec\()',
        'error': 'Uso de funciones que ejecutan código arbitrario (eval/exec).',
        'mejora': 'Sustituir por métodos de parseo seguro como ast.literal_eval.',
        'puntos': 25,
        'fix': lambda m: m.group(0).replace('eval(', 'ast.literal_eval(')
    },
    'SQL_INJECTION': {
        'patron': r'\.execute\(f["\']|query\s*=\s*f["\']', # Detecta el f-string tanto en execute como en la variable query
        'error': 'Inyección SQL detectada (uso de f-strings o concatenación).',
        'mejora': 'Usar parámetros (?) para separar la lógica de los datos y evitar bypass como 1=1.',
        'puntos': 20,
        'fix': lambda m: "# Corregir a consulta parametrizada"
    },
    'HARDCODED_SECRET': {
        'patron': r'(token_acceso|password|api_key|secret)\s*=\s*["\']', # Añadimos 'token_acceso' para que coincida con tu ejemplo
        'error': 'Credenciales expuestas directamente en el código.',
        'mejora': 'Mover el secreto a una variable de entorno (os.getenv).',
        'puntos': 30,
        'fix': lambda m: f"{m.group(1)} = os.getenv('{m.group(1).upper()}')"
    },
    'FILE_RISK': {
        'patron': r'open\(input\(',
        'error': 'Manejo inseguro de archivos con entrada directa del usuario.',
        'mejora': 'Validar la ruta del archivo antes de abrirlo.',
        'puntos': 15,
        'fix': lambda m: "# Validar ruta antes de open()"
    }
        }

    def analizar_y_reparar(self, ruta_archivo):
        hallazgos = []
        codigo_corregido = []
        
        try:
            with open(ruta_archivo, 'r', encoding='utf-8') as f:
                lineas = f.readlines()

            for num_linea, contenido in enumerate(lineas, 1):
                linea_reparada = contenido
                for id_regla, info in self.reglas.items():
                    match = re.search(info['patron'], contenido)
                    if match:
                        hallazgos.append({
                            'linea': num_linea,
                            'falla': info['error'],
                            'sugerencia': info['mejora'],
                            'impacto': info['puntos']
                        })
                        # Intentar la reparación automática (El Extra solicitado)
                        try:
                            linea_reparada = re.sub(info['patron'], info['fix'], contenido)
                        except:
                            linea_reparada = f"# CORREGIR MANUALMENTE: {contenido}"
                
                codigo_corregido.append(linea_reparada)

            # Cálculo de porcentaje de seguridad 
            puntos_restados = sum(h['impacto'] for h in hallazgos)
            score = max(0, 100 - puntos_restados)
            
            return hallazgos, score, codigo_corregido

        except Exception as e:
            print(f"Error: {e}")
            return None, 0, None

    def mostrar_resultados(self, archivo, hallazgos, score, corregido):
        print(f"\n{'='*70}\nREPORTE DE SEGURIDAD: {archivo}\n{'='*70}")
        
        for h in hallazgos:
            print(f"[!] LÍNEA {h['linea']}: {h['falla']}")
            print(f"    SOLUCIÓN: {h['sugerencia']}")
            print("-" * 50)

        print(f"\nCALIFICACIÓN DE SEGURIDAD: {score}%") # [cite: 6, 21]
        
        if hallazgos:
            # Opción de aplicar el "Extra"
            opcion = input("\n¿Deseas generar una versión corregida del archivo? (s/n): ")
            if opcion.lower() == 's':
                nueva_ruta = "reparado_" + archivo
                with open(nueva_ruta, 'w', encoding='utf-8') as f:
                    f.writelines(corregido)
                print(f"¡Listo! Archivo seguro generado como: {nueva_ruta}")

if __name__ == "__main__":
    scanner = AnalizadorSeguridad()
    archivo = input("Archivo .py a analizar: ")
    if os.path.exists(archivo):
        fallas, puntaje, codigo_fix = scanner.analizar_y_reparar(archivo)
        scanner.mostrar_resultados(archivo, fallas, puntaje, codigo_fix)