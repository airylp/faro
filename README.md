# faro

Qué puertos están abiertos en tu equipo y qué proceso los usa, las conexiones abiertas y, cuando
algo no conecta, una prueba paso a paso (DNS, TCP, TLS y HTTP) que explica dónde falla. App de
escritorio en Rust + egui para macOS, Windows y Linux.

![Puertos que escuchan, con el proceso elegido a la derecha](docs/faro-puertos.png)

## Instalar

macOS y Linux (descarga la última versión publicada; vuelve a ejecutarlo para actualizar o desinstalar):

```bash
curl -fsSL https://raw.githubusercontent.com/airylp/faro/main/install.sh | sh
```

Windows (PowerShell):

```powershell
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; irm https://raw.githubusercontent.com/airylp/faro/main/install.ps1 | iex
```

Para compilarlo con lo último de `main`: `… | sh -s -- compilar`.

## Qué hace

- **Puertos**: todo lo que escucha (TCP y UDP), quién puede conectarse («Toda la red», «Solo este
  equipo» o una dirección), el proceso, su usuario y el servicio habitual de ese puerto (PostgreSQL,
  Tomcat, Kafka…). Escribe un número en el filtro para saber si un puerto está libre.
- **El proceso**: memoria, CPU, desde cuándo corre, quién lo abrió, el ejecutable y el comando
  completo (para copiarlo). **Terminar** (le pide que se cierre) o **Forzar cierre**.
- **Conexiones**: las abiertas con otros equipos, con su proceso y estado (avisa de las que se
  quedan en CLOSE_WAIT).
- **Probar conexión**: `host:puerto`, una URL o una cadena JDBC. Resuelve el nombre, prueba cada
  dirección, hace el saludo TLS, revisa el certificado (vigencia, nombre, intermedios, si el sistema
  confía en él) y, si es web, pide la cabecera HTTP. Cada fallo con su explicación (puerto cerrado,
  cortafuegos, falta la VPN, CA interna…) y **Copiar el informe** para un ticket.
- **Tomcat**: encuentra las instalaciones (en marcha, por CATALINA_HOME/BASE o en las carpetas
  habituales; también se puede escribir la carpeta), lee `server.xml`, los descriptores de contexto y
  `tomcat-users.xml` (sin contraseñas), y hace el inventario de aplicaciones: WAR y carpetas, ruta de
  cada contexto, servlets, tecnologías (Axis2, Axis 1, CXF, JAX-WS, Spring, Jersey…) y los servicios
  web con sus operaciones y la URL del WSDL. Avisa de WAR sin desplegar, puertos ocupados por otro
  proceso, conectores AJP y descriptores rotos. Además:
  - **Logs**: errores recientes de `catalina.out`, `catalina.*.log` y `localhost.*.log` (con su causa),
    las aplicaciones que no arrancaron y cada error junto a su aplicación; se abren en el buscador.
  - **Manager**: con un usuario `manager-script` (de `tomcat-users.xml` o escrito a mano) pregunta qué
    aplicaciones están activas y cuántas sesiones tienen.
  - **Java**: cuál usa (del proceso, `setenv` o JAVA_HOME), su memoria (`-Xmx`…) y su cacerts, que se
    abre en keyutil.
  - **Certificados TLS** de los conectores: para quién son y cuándo vencen.
  - **Probar todos los WSDL** de una vez.
  - **Copiar informe** (Markdown) o **Guardar informe…** como `.md` o página `.html`.
- Se actualiza sola cada 3 segundos («En vivo»). Sin permisos de administrador no se sabe el proceso
  de los puertos de otros usuarios: abre faro como administrador para verlos.

![Prueba de conexión a un servidor HTTPS](docs/faro-probar.png)

## Licencia

MIT
