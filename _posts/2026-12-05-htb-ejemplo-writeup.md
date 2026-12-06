---
title: "HTB — Ejemplo de writeup (plantilla)"
date: 2026-12-05 20:00:00 -0500
categories: [Writeups, HTB]
tags: [htb, linux, web, privesc]
description: "Post de ejemplo que muestra el formato de los writeups: callouts de Obsidian, código e imágenes."
---

> [!info] Post de prueba
> Este post existe para comprobar que el sitio se construye bien en el primer despliegue.
> Bórralo (junto con `assets/img/htb-ejemplo-writeup/`) cuando publiques tu primer writeup real.

## Resumen

| Campo | Valor |
| --- | --- |
| Plataforma | Hack The Box |
| SO | Linux |
| Dificultad | Fácil |
| Técnicas | Enumeración web · LFI · SUID |

Máquina ficticia: una aplicación web con LFI expone credenciales y un binario SUID permite escalar a root.

## Reconocimiento

```console
$ nmap -p- --min-rate 5000 -sCV 10.10.11.10
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 8.9p1
80/tcp open  http    nginx 1.18.0
```

La imagen de abajo está escrita con sintaxis de Obsidian (`![[nmap.svg|640]]`):

![[nmap.svg|640]]

## Foothold

```bash
curl -s 'http://target.htb/index.php?page=../../../../etc/passwd'
```

> [!tip] Por qué funciona
> El parámetro `page` se concatena a un `include()` sin validar la ruta.

## Escalada

```bash
find / -perm -4000 -type f 2>/dev/null
```

> [!warning] Rabbit hole
> El kernel parece vulnerable, pero el exploit público tumba la máquina. No era el camino.

## Lecciones aprendidas

- Revisar siempre los parámetros que cargan archivos.
- Enumerar binarios SUID antes de buscar exploits de kernel.

## Remediación

| Hallazgo | Riesgo | Recomendación |
| --- | --- | --- |
| LFI en `page` | Alto | Lista blanca de páginas permitidas; nunca concatenar input a rutas |
| Binario SUID innecesario | Alto | Quitar el bit SUID (`chmod u-s`) y auditar con regularidad |

> [!danger]
> Las técnicas de este blog solo se usan en laboratorios o con autorización por escrito.
