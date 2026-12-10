"""Validador de token — versão de TESTE da integração Portal do Cooperado -> Unimed Ribeirão Preto.

Só valida o token e mostra o que veio nele (CRM e data/hora). Sem banco, sem cadastro, nada gravado em disco.
Mesma regra da aplicação real: AES-256-GCM, chave PBKDF2-SHA256(senha, salt, 200000), validade 2 min,
tolerância de 30 s para relógio adiantado, uso único.

Variáveis de ambiente:
  TOKEN_SENHA   chave de HOMOLOGAÇÃO combinada com o parceiro (nunca a de produção)   [obrigatória]
"""
import base64
import binascii
import hashlib
import html
import os
import re
import threading
import time
from datetime import datetime
from functools import lru_cache
from zoneinfo import ZoneInfo

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, request

SALT = "UnimedRP-demonstrativo-v1"
ITERACOES = 200_000
FUSO = ZoneInfo("America/Sao_Paulo")
VALIDADE, TOLERANCIA = 120, 30
FORMATO = re.compile(r"^(\d{1,10})\|(\d{14})$")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

_usados = {}                     # impressão do token -> instante (só em memória, some ao reiniciar)
_trava = threading.Lock()


class Invalido(Exception):
    pass


@lru_cache(maxsize=2)
def chave(senha):
    return hashlib.pbkdf2_hmac("sha256", senha.encode(), SALT.encode(), ITERACOES, 32)


def decodificar(token):
    t = token.strip().replace(" ", "+")
    t += "=" * (-len(t) % 4)
    try:
        return base64.urlsafe_b64decode(t) if ("-" in t or "_" in t) else base64.b64decode(t, validate=True)
    except (binascii.Error, ValueError):
        raise Invalido("O token não é um Base64 válido.")


def _abre(chave_aes, bruto, iv=12):
    try:
        return AESGCM(chave_aes).decrypt(bruto[:iv], bruto[iv:], None)
    except Exception:
        return None


def diagnostico(bruto, senha):
    """Tenta os erros de implementação mais comuns para dizer ao parceiro o que corrigir."""
    n = len(bruto)
    if bruto and all(c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-" for c in bruto):
        return ("Diagnóstico: o conteúdo decodificado também é Base64. O token foi codificado em Base64 duas "
                "vezes; envie base64_encode(IV + cifra + tag) uma vez só.")
    pb = lambda s: hashlib.pbkdf2_hmac("sha256", s, SALT.encode(), ITERACOES, 32)
    tentativas = [
        ("a chave combinada foi lida com quebra de linha ou espaço no fim (use trim)",
         [pb((senha + x).encode()) for x in ("\n", "\r\n", " ")]),
        ("o hash_pbkdf2 foi chamado sem o último parâmetro true (saída em hex em vez de binária)",
         [hashlib.pbkdf2_hmac("sha256", senha.encode(), SALT.encode(), ITERACOES, 32).hex()[:32].encode()]),
        ("a chave AES foi a própria senha, sem passar pelo PBKDF2", [senha.encode()[:32].ljust(32, b"\0")]),
        ("o salt usado não é 'UnimedRP-demonstrativo-v1' (ex.: salt vazio)",
         [hashlib.pbkdf2_hmac("sha256", senha.encode(), b"", ITERACOES, 32)]),
    ]
    try:
        tentativas.append(("a chave combinada foi convertida de hex para bytes; ela entra como texto",
                           [pb(bytes.fromhex(senha))]))
    except ValueError:
        pass
    for motivo, chaves in tentativas:
        if any(_abre(k, bruto) for k in chaves):
            return f"Diagnóstico: {motivo}."
    if _abre(chave(senha), bruto, 16):
        return "Diagnóstico: o IV tem 16 bytes; no AES-GCM use random_bytes(12)."
    if n >= 32 + 16 + 1 and _abre(chave(senha), bruto, 32):
        return "Diagnóstico: o IV tem 32 bytes; no AES-GCM use random_bytes(12) (32 é o tamanho da chave, não do IV)."
    return (f"Token com {n} bytes depois do Base64. Confira: chave combinada idêntica (texto, sem espaços), "
            "salt 'UnimedRP-demonstrativo-v1', 200000 iterações, IV de 12 bytes, ordem IV + cifra + tag.")


def validar(token):
    senha = os.environ.get("TOKEN_SENHA", "")
    if not senha:
        raise Invalido("Servidor sem TOKEN_SENHA configurada.")
    if not token or len(token) > 512:
        raise Invalido("Campo 'token' vazio ou grande demais.")
    bruto = decodificar(token)
    if len(bruto) < 12 + 16 + 1:
        raise Invalido(f"Token curto demais ({len(bruto)} bytes): esperado IV(12) + cifra + tag(16).")
    try:
        claro = AESGCM(chave(senha)).decrypt(bruto[:12], bruto[12:], None)
    except InvalidTag:
        raise Invalido("Falha ao descriptografar. " + diagnostico(bruto, senha))
    texto = claro.decode("utf-8", "replace")
    m = FORMATO.match(texto)
    if not m:
        raise Invalido(f"Descriptografou, mas o conteúdo está fora do formato CRM|yyyyMMddHHmmss: {texto!r}")
    try:
        instante = datetime.strptime(m.group(2), "%Y%m%d%H%M%S").replace(tzinfo=FUSO)
    except ValueError:
        raise Invalido(f"Data/hora inválida no token: {m.group(2)}")
    agora = datetime.now(FUSO)
    idade = (agora - instante).total_seconds()
    crm = m.group(1).lstrip("0")
    det = dict(crm=crm, texto=texto, instante=instante, agora=agora, idade=idade)
    if idade > VALIDADE:
        raise Invalido(f"Token vencido: gerado há {int(idade)} s (máximo {VALIDADE} s). "
                       "Confira se o relógio do servidor está certo e no horário de Brasília.", det)
    if idade < -TOLERANCIA:
        raise Invalido(f"Data/hora no futuro: {int(-idade)} s à frente (tolerância {TOLERANCIA} s). "
                       "O relógio do servidor está adiantado ou fora do horário de Brasília.", det)
    if not crm:
        raise Invalido("CRM vazio.", det)
    impressao = hashlib.sha256(bruto).hexdigest()
    with _trava:
        limite = time.time() - (VALIDADE + TOLERANCIA + 60)
        for k in [k for k, v in _usados.items() if v < limite]:
            del _usados[k]
        if impressao in _usados:
            raise Invalido("Token já usado. Cada clique deve gerar um token novo.", det)
        _usados[impressao] = time.time()
    return det


PAGINA = """<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Validador de token (teste)</title>
<style>body{{margin:0;font-family:Arial,sans-serif;background:#f4f6f8;color:#2b3544}}
.faixa{{background:#fff4e5;color:#8a4b00;text-align:center;font-size:13px;padding:8px}}
main{{max-width:900px;margin:40px auto;padding:0 20px}}.card{{background:#fff;border-radius:12px;padding:28px;
box-shadow:0 1px 3px rgba(0,0,0,.08)}}h1{{font-size:22px;margin:0 0 16px}}.ok{{color:#1d6b40}}.erro{{color:#a32329}}
table{{border-collapse:collapse;width:100%;margin-top:12px}}td{{padding:8px 6px 8px 0;border-bottom:1px solid #eef1f4;font-size:14px;word-break:break-all;vertical-align:top}}
td:first-child{{color:#6b7684;width:32%;word-break:normal}}code{{background:#eef1f4;padding:2px 6px;border-radius:4px}}</style></head>
<body><div class="faixa">Ambiente de TESTE da integração. Nenhum dado é gravado. Use CRMs de teste.</div>
<main><div class="card">{corpo}</div></main></body></html>"""


def linhas(det):
    f = "%d/%m/%Y %H:%M:%S"
    return ("<table>"
            f"<tr><td>CRM</td><td><b>{html.escape(det['crm'])}</b></td></tr>"
            f"<tr><td>Data/hora no token</td><td>{det['instante'].strftime(f)}</td></tr>"
            f"<tr><td>Recebido em</td><td>{det['agora'].strftime(f)}</td></tr>"
            f"<tr><td>Idade do token</td><td>{det['idade']:.0f} s</td></tr>"
            f"<tr><td>Texto descriptografado</td><td><code>{html.escape(det['texto'])}</code></td></tr>"
            "</table>")


@app.after_request
def cabecalhos(r):
    r.headers["Cache-Control"] = "no-store"
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
    return r


@app.get("/")
def inicio():
    return PAGINA.format(corpo="<h1>Validador de token</h1><p>Envie o token por <b>POST</b> em <code>/acesso</code>, "
                               "campo <code>token</code>, formulário padrão.</p>")


@app.get("/acesso")
def acesso_get():
    return PAGINA.format(corpo="<h1 class='erro'>Use POST</h1><p>Este endereço recebe o token por POST "
                               "(formulário com o campo <code>token</code>), não por link.</p>"), 405


def _campos():
    """Campos do POST: formulário normal ou, se vier JSON, o JSON."""
    dados = dict(request.form)
    if not dados:
        dados = {k: str(v) for k, v in (request.get_json(silent=True) or {}).items()}
    return dados


def _hex(b):
    return b.hex() if b else "(vazio)"


def _linha(rotulo, valor, destaque=False):
    estilo = ' style="background:#e7f4ec"' if destaque else ""
    return f"<tr><td>{html.escape(rotulo)}</td><td><code{estilo}>{html.escape(valor)}</code></td></tr>"


def depurar(dados):
    """Modo de depuração: o parceiro manda também crm e datahora; recalculamos o token com o mesmo IV."""
    token = dados.get("token", "")
    crm = dados.get("crm", "").strip()
    datahora = dados.get("datahora", "").strip()
    senha = os.environ.get("TOKEN_SENHA", "")
    claro = f"{crm}|{datahora}"
    linhas_ = [
        _linha("crm (recebido)", repr(dados.get("crm", ""))),
        _linha("datahora (recebida)", repr(dados.get("datahora", ""))),
        _linha("Texto claro esperado", claro),
        _linha("Texto claro em bytes (hex)", claro.encode().hex()),
        _linha("Campos recebidos no POST", ", ".join(sorted(dados)) or "(nenhum)"),
        _linha("Content-Type", request.content_type or "(nenhum)"),
        _linha("tokenRecebido (exato, entre aspas)", repr(token)),
        _linha("Tamanho do tokenRecebido", f"{len(token)} caracteres"),
    ]
    problemas = []
    if not (crm.isdigit() and len(datahora) == 14 and datahora.isdigit()):
        problemas.append("crm deve ter só dígitos e datahora exatamente 14 dígitos (yyyyMMddHHmmss).")
    try:
        bruto = decodificar(token)
    except Invalido as e:
        bruto = b""
        problemas.append(f"tokenRecebido: {e.args[0]}")
    iv = bruto[:12]
    k = chave(senha)
    linhas_ += [
        _linha("Chave AES derivada (PBKDF2, hex: só início e fim)", f"{k.hex()[:8]}...{k.hex()[-4:]}"),
        _linha("Bytes do tokenRecebido após Base64", f"{len(bruto)} (esperado {12 + len(claro.encode()) + 16} = "
                                                     f"IV 12 + texto {len(claro.encode())} + tag 16)"),
        _linha("IV recebido (12 primeiros bytes, hex)", _hex(iv)),
        _linha("Cifra recebida (hex)", _hex(bruto[12:-16])),
        _linha("Tag recebida (16 últimos bytes, hex)", _hex(bruto[-16:])),
    ]
    if len(iv) == 12 and claro:
        ct = AESGCM(k).encrypt(iv, claro.encode(), None)
        recalculado = base64.b64encode(iv + ct).decode()
        igual = recalculado == token.strip()
        linhas_ += [
            _linha("Cifra recalculada (hex)", _hex(ct[:-16]), _hex(ct[:-16]) == _hex(bruto[12:-16])),
            _linha("Tag recalculada (hex)", _hex(ct[-16:]), _hex(ct[-16:]) == _hex(bruto[-16:])),
            _linha("tokenRecalculado (mesmo IV do recebido)", recalculado, igual),
            _linha("tokenRecebido == tokenRecalculado", "SIM" if igual else "NÃO", igual),
        ]
        if not igual:
            if bruto[12:-16] != ct[:-16] and len(bruto) == len(iv + ct):
                problemas.append("Mesmo tamanho, mas cifra diferente: a chave AES ou o texto claro são diferentes "
                                 "(compare a chave derivada e o texto claro em hex).")
            elif len(bruto) != len(iv + ct):
                problemas.append("Tamanho diferente do esperado: o IV não tem 12 bytes, falta a tag, "
                                 "ou o texto claro cifrado é outro.")
            if bruto:
                problemas.append(diagnostico(bruto, senha))
    try:
        claro_rec = AESGCM(k).decrypt(bruto[:12], bruto[12:], None).decode("utf-8", "replace") if bruto else ""
        linhas_.append(_linha("tokenRecebido descriptografado", claro_rec, True))
    except Exception:
        linhas_.append(_linha("tokenRecebido descriptografado", "falhou (chave/IV/tag não batem)"))
    prob = "".join(f"<li>{html.escape(p)}</li>" for p in problemas)
    corpo = ("<h1>Depuração do token</h1><p>Modo temporário: recebemos crm e datahora junto com o token e "
             "recalculamos o token com o mesmo IV. Não usar com dados reais.</p>"
             + (f"<ul class='erro'>{prob}</ul>" if prob else "<p class='ok'><b>Tudo confere.</b></p>")
             + "<table>" + "".join(linhas_) + "</table>")
    return PAGINA.format(corpo=corpo)


@app.post("/acesso")
def acesso():
    dados = _campos()
    if dados.get("crm") or dados.get("datahora"):
        app.logger.info("modo depuração crm=%s", dados.get("crm"))
        return depurar(dados)
    try:
        det = validar(dados.get("token", ""))
    except Invalido as e:
        motivo = html.escape(str(e.args[0]))
        extra = linhas(e.args[1]) if len(e.args) > 1 else ""
        app.logger.info("token recusado: %s", e.args[0].split(":")[0])
        return PAGINA.format(corpo=f"<h1 class='erro'>Token recusado</h1><p>{motivo}</p>{extra}"), 403
    app.logger.info("token aceito crm=%s idade=%.0fs", det["crm"], det["idade"])
    return PAGINA.format(corpo="<h1 class='ok'>Token válido</h1><p>Na aplicação real, o médico entraria agora na "
                               "tela de cadastro de e-mails deste CRM.</p>" + linhas(det))


@app.get("/saude")
def saude():
    return {"ok": True, "senha_configurada": bool(os.environ.get("TOKEN_SENHA"))}
