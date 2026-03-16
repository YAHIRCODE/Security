import re
import os

class AnalizadorSeguridad:
    def __init__(self):
        # Definición de vulnerabilidades y criterios (Etapa 1 y 2)
        # Se basa en investigar fallos comunes como eval, inyección y credenciales [cite: 9, 11, 12, 13]
        self.reglas = {
            'FUNCION_PELIGROSA': {
                'patron': r'(\beval\(|\bexec\()',
                'error': 'Uso de funciones que ejecutan código arbitrario (eval/exec).',
                'mejora': 'Evita estas funciones con datos externos; usa librerías de parseo seguro.',
                'puntos': 25
            },
            'INYECCION_SQL': {
                'patron': r'\.execute\(f["\'].*\{.*\}["\']\)|"SELECT .* \+ .*',
                'error': 'Posible Inyección SQL al construir consultas con texto directo.',
                'mejora': 'Usa consultas parametrizadas (placeholder ?) para separar datos del código SQL.',
                'puntos': 20
            },
            'CREDENCIAL_EXPUESTA': {
                'patron': r'(password|api_key|token|secret)\s*=\s*["\'][^"\']+["\']',
                'error': 'Credenciales o llaves escritas directamente en el código (Hardcoded).',
                'mejora': 'Almacena estos datos en variables de entorno o archivos .env protegidos.',
                'puntos': 30
            },
            'MANEJO_ARCHIVOS': {
                'patron': r'open\(\s*input\(',
                'error': 'Apertura de archivos usando entrada directa del usuario sin validar.',
                'mejora': 'Limpia y valida la ruta del archivo antes de intentar abrirlo.',
                'puntos': 15
            }
        }

    def analizar(self, ruta_archivo):
        hallazgos = []
        try:
            with open(ruta_archivo, 'r', encoding='utf-8') as f:
                lineas = f.readlines()

            for num_linea, contenido in enumerate(lineas, 1):
                for id_regla, info in self.reglas.items():
                    if re.search(info['patron'], contenido):
                        hallazgos.append({
                            'linea': num_linea,
                            'falla': info['error'],
                            'sugerencia': info['mejora'],
                            'impacto': info['puntos']
                        })
            
            # Cálculo de porcentaje de seguridad [cite: 6, 7]
            puntos_restados = sum(h['impacto'] for h in hallazgos)
            score = max(0, 100 - puntos_restados)
            return hallazgos, score

        except Exception as e:
            print(f"Error al leer el archivo: {e}")
            return None, 0

    def generar_reporte(self, archivo, hallazgos, score):
        print("\n" + "="*70)
        print(f" RESULTADO DEL ANÁLISIS: {archivo}")
        print("="*70)

        if not hallazgos:
            print("Resultado: Código altamente seguro. No se detectaron patrones de riesgo.")
        else:
            for h in hallazgos:
                # Muestra línea, explicación y recomendación [cite: 4, 16]
                print(f"[!] LÍNEA {h['linea']}: {h['falla']}")
                print(f"    CORRECCIÓN: {h['sugerencia']}")
                print("-" * 50)

        # Interpretación sencilla del resultado [cite: 8]
        print(f"\nPORCENTAJE DE SEGURIDAD: {score}%")
        if score < 50:
            print("ESTADO: CRÍTICO - Requiere atención inmediata.")
        elif score < 90:
            print("ESTADO: ADVERTENCIA - Se recomienda mejorar las prácticas.")
        else:
            print("ESTADO: SEGURO")
        print("="*70 + "\n")

if __name__ == "__main__":
    scanner = AnalizadorSeguridad()
    print("--- BIENVENIDO AL ANALIZADOR DE SEGURIDAD PYTHON ---")
    ruta = input("Ingresa el nombre del archivo .py a revisar: ")
    
    if os.path.exists(ruta):
        resultados, calificacion = scanner.analizar(ruta)
        if resultados is not None:
            scanner.generar_reporte(ruta, resultados, calificacion)
    else:
        print("El archivo no existe. Verifica la ruta.")