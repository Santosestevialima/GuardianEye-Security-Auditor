import requests 
def analisar_site(url):
    print(f"\nEscaneando site: {url}")
    try:
        resposta = requests.get(url)
        html = resposta.text
        
        if "<script>" in html:
            print("[!] Possível uso de scripts no site")

        if "eval(" in html:
            print("[!] Uso de eval detectado")

        if "innerHTML" in html:
            print("[!] Possível risco de XSS")

        print("\nScan finalizado")

    except Exception as erro:
        print("Erro ao acessar o site:", erro)


url = input("Digite a URL do site: ")

analisar_site(url)