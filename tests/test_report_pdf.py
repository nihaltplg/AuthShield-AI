from test_enterprise import register, login

def test_reports_and_model(client):
    assert client.get('/reports/export.pdf').status_code in (302,401)
    register(client)
    login(client)
    dates='?from=2026-01-01&to=2026-03-31'
    for path,word in [('/alerts','alert-open'),('/reports','PDF indir'),('/ai-model','Gradient Boosting')]:
        response=client.get(path)
        assert response.status_code==200 and word in response.text
    pdf=client.get('/reports/export.pdf'+dates)
    assert pdf.status_code==200 and pdf.data.startswith(b'%PDF')
    assert 'attachment' in pdf.headers['Content-Disposition']
    assert client.get('/reports/export.pdf?from=2026-02-02&to=2026-01-01').status_code==400
    assert client.get('/reports/export.csv'+dates).mimetype=='text/csv'
