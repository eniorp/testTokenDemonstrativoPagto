# Validador de token — teste da integração (Render)

Versão mínima, só para o parceiro testar a geração do token antes do endpoint oficial existir.
Recebe `POST /acesso` com o campo `token`, valida com a mesma regra da aplicação real e mostra
o CRM e a data/hora que vieram no token. Sem banco, nada é gravado.

## Publicar no Render
1. Crie um repositório **privado** no GitHub só com estes arquivos (`app.py`, `requirements.txt`, `render.yaml`, `.gitignore`).
2. No Render: New > Blueprint (ou Web Service) > escolha o repositório. O `render.yaml` já define build e start.
3. Em Environment, informe `TOKEN_SENHA` com uma chave **só de homologação**
   (gere com `python -c "import secrets; print(secrets.token_urlsafe(32))"`). Nunca a de produção.
4. Endereço para o parceiro: `https://<nome>.onrender.com/acesso`. Teste rápido: `https://<nome>.onrender.com/saude`.

No plano gratuito o serviço dorme sem uso: a primeira chamada pode levar ~1 minuto.
Depois do teste, apague o serviço ou troque a chave.
