# Sistema de Login

Tela de cadastro e login em Python, feita com foco em **segurança básica**: a senha nunca é guardada em texto puro e há proteção contra tentativas repetidas.

## O que faz

- **Cadastro e login** com e-mail e senha.
- **Senha protegida:** guardada com hash PBKDF2-HMAC-SHA256 (600 mil iterações) e salt aleatório por usuário.
- **Comparação segura** dos hashes (`hmac.compare_digest`).
- **Bloqueio de tentativas:** após 5 erros seguidos, o login fica bloqueado por 30 segundos.
- **Regras de senha:** entre 8 e 128 caracteres.
- **Troca de senha** validando a senha atual.

## Como rodar

Requisitos: Python 3.10 ou superior (usa só a biblioteca padrão, com Tkinter).

```bash
python Login.py
```

Os usuários ficam no arquivo `usuarios.db` (SQLite), criado ao lado do `Login.py`.

## Observações

Este projeto é um estudo e serve de base para telas de acesso. Para uso em produção, acrescente HTTPS, recuperação de senha por e-mail e um banco de dados em servidor.

---
Feito por **Luis Dev** · [@luisrlq171](https://instagram.com/luisrlq171)
