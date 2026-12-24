FROM python:3.9
ADD . /srv
WORKDIR /srv
RUN pip install -r requirements.txt
EXPOSE 8000
CMD python -m app.run
