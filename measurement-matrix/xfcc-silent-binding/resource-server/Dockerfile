FROM maven:3.10-eclipse-temurin-21@sha256:f730a52ec8fe6a7d1de467e7e06f5dc002691ef6c631ef6b7fb166f56b6e1ba2 AS build
WORKDIR /build
COPY pom.xml .
RUN mvn -q -B dependency:go-offline
COPY src ./src
# Tests are not skipped. XfccHeaderTests is self-contained and pins the exact parse
# behaviour that separates X1 from X2, so the image will not build if that behaviour
# changes.
RUN mvn -q -B package

FROM eclipse-temurin:21-jre@sha256:ff92a063dac03a29fca3987bcfc66aa5f17769542df802bbf7d2ebaba4df8ebe
WORKDIR /app
COPY --from=build /build/target/xfcc-resource-server-1.0.0.jar app.jar
# Nothing here needs root.
USER 1000:1000
EXPOSE 8082
# Four of these run at once. Cap the heap so the set fits alongside Envoy on a
# shared integration host.
ENV JAVA_TOOL_OPTIONS="-Xmx192m -XX:MaxMetaspaceSize=192m"
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
