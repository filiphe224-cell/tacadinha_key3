# Tacadinha License API

API em Node.js/Express para:

- Gerar keys com duração (`1h`, `1d`, `3d`, `7d`, `15d`, `30d`, `lifetime`)
- Validar key e **vincular** ao primeiro navegador que validar (bloqueia uso em outros navegadores)
- (Admin) Resetar/desvincular uma key (para transferir para outro navegador)

## Deploy separado da extensão

Para subir a API em um repositório separado, crie um repo novo no GitHub e copie **somente** o conteúdo desta pasta `api/`.

## Variáveis de ambiente

- `PORT`: porta do servidor (Render define automaticamente)
- `TACADINHA_KEY_SECRET`: segredo para assinar/validar keys (obrigatório)
- `TACADINHA_ADMIN_TOKEN`: token admin (obrigatório para gerar/resetar keys)
- `DATABASE_URL`: Postgres (obrigatório para vínculo key → navegador)
- `TACADINHA_PG_SSL=1`: habilita SSL no Postgres (use se seu provider exigir)

Dev/local:

- `TACADINHA_ALLOW_MEMORY_STORE=1`: roda sem banco (não recomendado; perde vínculos ao reiniciar)

## Rodar local

```bash
npm install
npm start
```

## Endpoints

### Gerar key (admin)

`POST /v1/keys/generate`

Header:

- `Authorization: Bearer <TACADINHA_ADMIN_TOKEN>`

Body:

```json
{ "duration": "1h" }
```

Valores aceitos em `duration`:

- `1h`, `1d`, `3d`, `7d`, `15d`, `30d`, `lifetime`

Compatível:

```json
{ "daysValid": 30 }
```

### Validar (e vincular) key

`POST /v1/keys/validate`

Body:

```json
{ "key": "XXXX-....", "deviceId": "...." }
```

- Na **primeira** validação, a key é vinculada ao `deviceId`.
- Nas próximas validações:
  - Se for o mesmo `deviceId`: retorna `valid: true`
  - Se for outro `deviceId`: retorna `valid: false` com motivo

### Resetar/desvincular key (admin)

`POST /v1/keys/reset`

Header:

- `Authorization: Bearer <TACADINHA_ADMIN_TOKEN>`

Body:

```json
{ "key": "XXXX-...." }
```

ou

```json
{ "keyHash": "<sha256 hex>" }
```

Retorna `{ "ok": true, "deleted": 0 | 1 }`.

