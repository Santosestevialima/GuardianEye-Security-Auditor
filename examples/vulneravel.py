usuario = input("digite o nome ")
db.execute("SELECT * FROM users WHERE name ='" + usuario + "'")