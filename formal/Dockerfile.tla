# spec: docs/development/testing.md §3.5
FROM eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70

COPY tla2tools.sha256 /opt/tla/tla2tools.sha256

RUN set -eu \
    && cd /opt/tla \
    && wget -q -O tla2tools.jar https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar \
    && sha256sum -c /opt/tla/tla2tools.sha256 \
    && chmod 0444 /opt/tla/tla2tools.jar \
    && rm -f /opt/tla/tla2tools.sha256

USER 65532:65532
ENTRYPOINT ["java", "-cp", "/opt/tla/tla2tools.jar", "tlc2.TLC"]
