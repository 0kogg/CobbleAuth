FROM eclipse-temurin:25-jdk

WORKDIR /workspace

COPY gradle/ gradle/
COPY gradlew settings.gradle.kts stonecutter.gradle.kts stonecutter.properties.toml gradle.properties ./
COPY build.fabric.gradle.kts build.neoforge.gradle.kts LICENSE ./
COPY assets/ assets/
COPY src/ src/

RUN chmod +x gradlew

CMD ["./gradlew", "build", "test", "--no-daemon"]
