# Tinkuy IG v1.2 - Gabriel Dellavitta 2026

## Instalación
    pip install -r requirements.txt
    playwright install chromium

## Uso
    # solo si el contenido requiere sesión (login manual, la herramienta no toca credenciales)
    python collector.py --login

    python collector.py "https://www.instagram.com/p/XXXXXXXXXXX/" --expediente "Causa 123/26" --operador "Nombre Apellido" --cargo "Perito informático forense" --lugar "Ciudad" [--autenticada]

Genera `evidencias/IEC_<fecha>Z/` con: captura PNG, DOM renderizado HTML, PDF de la página, texto visible,
HAR completo (reservado) y HAR sanitizado, medios, `manifest.json`, `informe.html/.pdf`,
`acta_adquisicion.html/.pdf`, `registro_acciones.txt` y `SHA256SUMS.txt`.

## Personalización
- `config.json`: organismo, dependencia, expediente, operador, logo (ruta relativa), colores, fuente, textos.
- `templates/informe.html.j2` y `templates/acta.html.j2`: HTML/CSS libres (Jinja2).

## Ejecución en Windows
Doble clic en `ejecutar.bat`: verifica que Python 3.9+ de 64 bits esté instalado (si no, ofrece instalarlo con winget o abre la
página oficial), prepara un entorno virtual con las dependencias y Chromium la primera vez, y muestra un menú.

## Formatos de informe y acta
En `config.json`: `formato_acta` y `formato_informe` aceptan `"pdf"`, `"html"` o `"ambos"` (por defecto: ambos formatos para el acta y el informe).

## Carruseles
La herramienta lee primero los datos que la propia página trae con todas las diapositivas (`carrusel/datos_carrusel.json`)
y descarga cada imagen/video original. Si no los encuentra, recorre `?img_index=N` y, como último recurso, el botón «Siguiente».
