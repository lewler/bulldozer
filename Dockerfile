FROM public.ecr.aws/lts/ubuntu:24.04_stable

ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /usr/bulldozer

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates python3 python3-pip mktorrent curl libwebp-dev libavif-dev ffmpeg mediainfo \
    && ln -s "$(which python3)" /usr/bin/python \
    && rm -rf /var/lib/apt/lists/*

# Node.js is only needed to run podcast-dl. Use the current LTS line.
RUN curl -fsSL https://deb.nodesource.com/setup_26.x -o nodesource_setup.sh \
    && bash nodesource_setup.sh \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf nodesource_setup.sh /var/lib/apt/lists/*

RUN npm install -g podcast-dl@12

# Dependencies first, so code changes do not reinstall them.
COPY requirements.txt /usr/bulldozer/requirements.txt
RUN pip install --no-cache-dir --break-system-packages -r requirements.txt

COPY ./ /usr/bulldozer

CMD ["python", "bulldozer", "--check-config"]
