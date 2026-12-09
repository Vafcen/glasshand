# puente-x11

Puente local y seguro para que un agente de IA opere un escritorio Linux con X11: capturas, clics, teclado y lectura de la interfaz por accesibilidad.

Estado: **fase 1, diseño y modelo de amenazas.** Todavía no hay código.

## Principios

- Solo local: servidor MCP por stdio, sin puertos de red.
- Texto antes que imágenes: el árbol de accesibilidad recortado es la vista por defecto; las capturas son reducidas y a pedido.
- Seguro por diseño: corte de emergencia, lista de aplicaciones permitidas, nunca escribe en campos de contraseña, registro de cada acción y toda tecla presionada se suelta al instante.
- Nada se fusiona sin pruebas en verde: CI con escritorio virtual (Xvfb), análisis estático y auditoría de dependencias.

## Fases

1. Diseño y modelo de amenazas (`docs/`).
2. Versión básica: captura, clic y teclado con XTest, con CI y pruebas en Xvfb.
3. Accesibilidad (AT-SPI) sin encender el lector de pantalla.
4. Revisión de seguridad y primera versión etiquetada.
