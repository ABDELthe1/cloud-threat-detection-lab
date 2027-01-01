FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client
# Meme identifiant que le compte lab : il possede la cle SSH et le dossier des incidents
RUN useradd --uid 1000 --create-home responder
WORKDIR /app
COPY *.py ./
USER responder
CMD ["python", "-u", "serveur.py"]
