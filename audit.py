import os
import re
def analisar_codigo(caminho_projecto):
    print(f"--- Iniciando Auditoria em: {caminho_projecto} --- \n")
    resultados = []
    
#padrao para destacar SQL Injection simples 
    padrao_sql_injection = re.compile(r"execute\(f?['\"].*\{.*\}['\"]|execute\(.*\+ .*\)")
    padrao_xss = re.compile(r"\.innerHTML\s*=|eval\(|dangerouslySetInnerHTML")
    padrao_segredos = re.compile(r"password\s*=|senha\s*=|api_key\s*=|token\s*=|secret\s*=", re.IGNORECASE)
    padroes_command = re.compile(r"os\.system|subprocess\.run|subprocess\.call|subprocess\.Popen" , re.IGNORECASE)
    
    for raiz , diretorios , arquivos  in os.walk(caminho_projecto):
        for arquivo in arquivos:
            if arquivo.endswith(('.py' , '.php' , '.js')):
                caminho_completo = os.path.join(raiz , arquivo)
                with open(caminho_completo  , "r" ,  encoding='utf-8') as f: 
                    linhas = f.readlines()
                    for i , linha in enumerate(linhas):
                        
                        if padrao_sql_injection.search(linha):
                            
                            print(f"[!] ALERTA DE SEGURANÇA em {arquivo} (Linha {i+1})")
                            print(f"    Trecho: {linha.strip()}")
                            print(f"    Risco: Possível SQL Injection detectado.")
                            resultados.append({
                                "tipo": "SQL Injection",
                                "arquivo": arquivo , 
                                "linha" : i + 1,
                                "codigo": linha.strip(),
                                
                            })
                            
                        if padrao_xss.search(linha):
                            print(f"[!] ALERTA DE XSS em {arquivo} (Linha {i+1})")
                            print(f"    Trecho: {linha.strip()}")
                            print(f"    Risco: Possível execução de script malicioso.")
                            
                            
                            
                            resultados.append({
                                "tipo": "XSS",
                                "arquivo": arquivo ,
                                "linha" : i + 1,
                                "codigo": linha.strip(),
                            })
                            
                        if padrao_segredos.search(linha):
                            print(f"[!] ALERTA DE SEGREDO EXPOSTO em {arquivo} (Linha {i+1})")
                            print(f"    Trecho: {linha.strip()}")
                            print(f"    Risco: Possível Senha , token  ou chave exposta  no código.")
                            
                            
                            
                            resultados.append({
                                "arquivo": arquivo , 
                                "linha" : i + 1,
                                "tipo": "Secret Exposure",
                                "codigo": linha.strip(),
                            })
                        if padroes_command.search(linha):
                            print(f"[!] ALERTA DE COMMAND INJECTIONem {arquivo} (Linha {i+1})")
                            print(f"    Trecho: {linha.strip()}")
                            print(f"    Risco: Execução de comando do sistema com entrada possivelmente manipulável.")
                            
                            
                            
                            resultados.append({
                                "arquivo": arquivo , 
                                "linha" : i + 1,
                                "tipo": "Command Injection",
                                "codigo": linha.strip(),
                            })
                            
                        
                        
                            
                            
        with open("reports/relatorio.txt" , "w") as f:
            
            f.write("GUARDIANEYE SECURITY REPORT\n")
            f.write("---------------------------\n\n")

            f.write(f"Total de vulnerabilidades: {len(resultados)}\n\n")

            for r in resultados :
                f.write(f"Tipo: {r['tipo']}\n")
                f.write(f"arquivo: {r['arquivo']}\n")
                f.write(f"linha: {r['linha']}\n")
                f.write(f"codigo: {r['codigo']}\n")
                f.write("\n")
        
analisar_codigo('.')
