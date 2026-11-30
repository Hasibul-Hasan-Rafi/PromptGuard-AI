with open('backend/templates/index.html', encoding='utf-8') as f:
    c = f.read()
start = c.find('id="panel-defense-lab"')
end = c.find('id="panel-', start + 20)
print(c[start+1500:end])

