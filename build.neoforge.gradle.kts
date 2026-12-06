import dev.kikugie.stonecutter.controller.task.StonecutterTaskMutexService

plugins {
    id("net.neoforged.moddev") version "2.0.149"
}

version = "${sc.properties["mod.version"]}+${sc.current.version}"
base.archivesName = "${sc.properties["mod.id"]}-neoforge"

val requiredJava: JavaVersion = when {
    sc.current.parsed >= "26.1" -> JavaVersion.VERSION_25
    sc.current.parsed >= "1.20.5" -> JavaVersion.VERSION_21
    else -> JavaVersion.VERSION_17
}

dependencies {
    // Optional Cloth Config client UI integration (recommended, not required at runtime).
    compileOnly("maven.modrinth:cloth-config:${sc.properties["deps.cloth_config"]}")

    testImplementation("io.netty:netty-buffer:4.2.16.Final")
    testImplementation("io.netty:netty-codec-base:4.2.16.Final")
    testImplementation("io.netty:netty-common:4.2.16.Final")
    testImplementation("io.netty:netty-transport:4.2.16.Final")
    testImplementation("io.netty:netty-handler:4.2.16.Final")
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

repositories {
    fun strictMaven(url: String, alias: String, vararg groups: String) = exclusiveContent {
        forRepository { maven(url) { name = alias } }
        filter { groups.forEach(::includeGroup) }
    }
    strictMaven("https://www.cursemaven.com", "CurseForge", "curse.maven")
    strictMaven("https://api.modrinth.com/maven", "Modrinth", "maven.modrinth")
}

val testUser = providers.gradleProperty("cobbleauth.testUsername")
    .orElse(providers.gradleProperty("endoauth.testUsername")).orNull
val testServer = providers.gradleProperty("cobbleauth.testServer")
    .orElse(providers.gradleProperty("endoauth.testServer"))
    .orElse("127.0.0.1:25565").get()

neoForge {
    enable {
        version = sc.properties["deps.neo_loader"]
        // This environment's system JRE cannot compile with --release 25; the
        // binary-patch pipeline avoids NeoForm recompilation entirely.
        setDisableRecompilation(true)
    }

    mods {
        register("cobbleauth") {
            sourceSet(sourceSets.main.get())
        }
    }

    runs {
        register("client") {
            gameDirectory = file("../../run/")
            client()
            if (testUser != null) {
                programArgument("--username")
                programArgument(testUser)
                programArgument("--quickPlayMultiplayer")
                programArgument(testServer)
            }
        }
        register("server") {
            gameDirectory = file("../../run/")
            server()
        }
    }
}

java {
    withSourcesJar()
    targetCompatibility = requiredJava
    sourceCompatibility = requiredJava

    toolchain {
        vendor = JvmVendorSpec.ADOPTIUM
        languageVersion = JavaLanguageVersion.of(requiredJava.majorVersion)
    }
}

val resourceProps = mapOf(
    "id" to sc.properties["mod.id"],
    "name" to sc.properties["mod.name"],
    "version" to sc.properties["mod.version"],
    "minecraft" to sc.properties["mod.mc_compat"],
    "java" to "JAVA_${requiredJava.majorVersion}"
)

tasks {
    processResources {
        resourceProps.forEach { (key, value) -> inputs.property(key, value) }
        filesMatching("META-INF/neoforge.mods.toml") { expand(resourceProps) }
        filesMatching("*.mixins.json") { expand("java" to resourceProps["java"]!!) }

        exclude("fabric.mod.json", "*.ct", "*.classtweaker")
    }

    named("createMinecraftArtifacts") {
        dependsOn("stonecutterGenerate")
        usesService(StonecutterTaskMutexService.create(gradle, name))
    }

    test {
        useJUnitPlatform()
    }

    withType<AbstractArchiveTask> {
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
    }

    withType<Jar> {
        val name = sc.properties["mod.id"]
        inputs.property("mod_id", name)
        from("../../LICENSE") { rename { "$it-$name" } }
    }

    register<Copy>("buildAndCollect") {
        group = "build"
        from(jar.flatMap { it.archiveFile }, named<Jar>("sourcesJar").flatMap { it.archiveFile })
        into(rootProject.layout.buildDirectory.file("libs/${sc.properties["mod.version"]}"))
    }
}
