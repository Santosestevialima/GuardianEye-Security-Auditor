from flask import Flask, render_template, request
import requests
import re

app = Flask(__name__)


def analisar_site(url):
    resultados = []

    try:
        resposta = requests.get(url, timeout=10)
        html = resposta.text
        headers = resposta.headers

        # Verificação simples de possíveis sinais de XSS no conteúdo público
        if re.search(r"\.innerHTML\s*=|eval\(|dangerouslySetInnerHTML", html, re.IGNORECASE):
            resultados.append("Possível risco de XSS detectado no conteúdo público do site.")

        # Verificação de headers de segurança
        if "Content-Security-Policy" not in headers:
            resultados.append("Header ausente: Content-Security-Policy.")

        if "X-Frame-Options" not in headers:
            resultados.append("Header ausente: X-Frame-Options.")

        if "X-Content-Type-Options" not in headers:
            resultados.append("Header ausente: X-Content-Type-Options.")

        if "Strict-Transport-Security" not in headers:
            resultados.append("Header ausente: Strict-Transport-Security.")

        # Verificação simples de campo de senha
        if re.search(r'<input[^>]+type=["\']password["\']', html, re.IGNORECASE):
            resultados.append("Campo de senha encontrado. Vale revisar proteção do formulário.")

        if not resultados:
            resultados.append("Nenhum sinal simples de vulnerabilidade foi encontrado nesta análise inicial.")

    except requests.exceptions.RequestException as erro:
        resultados.append(f"Erro ao acessar a URL: {erro}")

    return resultados


@app.route("/", methods=["GET", "POST"])
def index():
    resultados = []
    url = ""

    if request.method == "POST":
        url = request.form.get("url", "").strip()

        if url:
            if not url.startswith("http://") and not url.startswith("https://"):
                url = "http://" + url

            resultados = analisar_site(url)
        else:
            resultados.append("Digite uma URL válida.")

    return render_template("index.html", resultados=resultados, url=url)


if __name__ == "__main__":
    app.run(debug=True)