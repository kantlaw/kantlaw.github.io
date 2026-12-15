---
# Nombre del archivo: _posts/AAAA-MM-DD-plataforma-maquina.md   (ej. 2026-12-05-htb-cicada.md)
# Las imágenes van en: assets/img/plataforma-maquina/          (mismo slug, sin la fecha)
title: "HTB — NombreMáquina"
date: 2026-12-05 20:00:00 -0500
categories: [Writeups, HTB]            # o [Writeups, TryHackMe]
tags: [htb, windows, ad, privesc]      # plataforma + SO + técnicas (en minúsculas)
description: "Resumen de una línea que aparece en la portada y en buscadores."
# logo: logo.png                         # logo pequeño junto al título en la portada (assets/img/<slug>/logo.png)
# image:                               # banner opcional (si lo activas, el archivo debe existir)
#   path: banner.png                   # assets/img/<slug>/banner.png
#   alt: "NombreMáquina — Hack The Box"
# pin: true                            # fijar en la portada
# mermaid: true                        # habilitar diagramas mermaid
---

## Resumen

| Campo | Valor |
| --- | --- |
| Plataforma | Hack The Box |
| SO | Windows |
| Dificultad | Media |
| IP | `10.10.11.X` |
| Técnicas | Enumeración SMB · Kerberoasting · Abuso de ACL |

Breve descripción de la cadena de ataque en 2–3 frases.

> [!note] Cadena de ataque
> Servicio expuesto → credenciales → foothold → vector de escalada → root/SYSTEM.

## Reconocimiento

```console
$ nmap -p- --min-rate 5000 -sCV -oA nmap/full 10.10.11.X
```

![[nmap.png]]

Qué servicios importan y por qué.

## Foothold

Pasos para conseguir el primer acceso. Comandos en bloques con su lenguaje:

```bash
nxc smb 10.10.11.X -u 'user' -p 'pass' --shares
```

> [!tip] Por qué funciona
> Explica la vulnerabilidad o el error de configuración.

## Escalada

### Enumeración local

```powershell
whoami /priv
```

### Explotación

Vector de escalada y prueba (`root.txt` / `Administrator`).

> [!warning]
> Pon aquí los "rabbit holes" o lo que casi rompe la máquina.

## Lecciones aprendidas

- Qué haría distinto.
- Qué técnica o herramienta nueva aprendí.
- Qué me llevo a la metodología de la CPTS.

## Remediación

| Hallazgo | Riesgo | Recomendación |
| --- | --- | --- |
| Ejemplo: SMB con acceso anónimo | Alto | Deshabilitar sesiones nulas y revisar permisos de los shares |
| Ejemplo: cuenta de servicio con SPN y contraseña débil | Alto | Contraseñas largas/gMSA, AES-only, monitorizar TGS-REQ RC4 |

## Referencias

- [Enlace a documentación o CVE](https://example.com)
