plugins {
    // Applies the correct Loom variant for the active Minecraft version.
    id("dev.kikugie.loom-back-compat")
}

version = "${sc.properties["mod.version"]}+${sc.current.version}"
base.archivesName = "${sc.properties["mod.id"]}-fabric"

val requiredJava: JavaVersion = when {
    sc.current.parsed >= "26.1" -> JavaVersion.VERSION_25
    sc.current.parsed >= "1.20.5" -> JavaVersion.VERSION_21
    else -> JavaVersion.VERSION_17
}

repositories {
    fun strictMaven(url: String, alias: String, vararg groups: String) = exclusiveContent {
        forRepository { maven(url) { name = alias } }
        filter { groups.forEach(::includeGroup) }
    }
    strictMaven("https://www.cursemaven.com", "CurseForge", "curse.maven")
    strictMaven("https://api.modrinth.com/maven", "Modrinth", "maven.modrinth")
}

dependencies {
    minecraft("com.mojang:minecraft:${sc.current.version}")
    loomx.applyMojangMappings()

    modImplementation("net.fabricmc:fabric-loader:${sc.properties["deps.fabric_loader"]}")
    // The published mod declares a dependency on the aggregate `fabric-api` mod,
    // so the dev runtime needs the full API jar, not just individual modules.
    modImplementation("net.fabricmc.fabric-api:fabric-api:${sc.properties["deps.fabric_api"]}")
    // Optional Mod Menu and Cloth Config client UI integrations (recommended, not required at runtime).
    modCompileOnly("maven.modrinth:modmenu:${sc.properties["deps.modmenu"]}")
    modCompileOnly("maven.modrinth:cloth-config:${sc.properties["deps.cloth_config"]}")

    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

loom {
    fabricModJsonPath = rootProject.file("src/main/resources/fabric.mod.json")

    decompilerOptions.named("vineflower") {
        options.put("mark-corresponding-synthetics", "1")
    }

    runConfigs.all {
        preferGradleTask = true
        generateRunConfig = true
        runDirectory = rootProject.file("run")
        jvmArguments.add("-Dmixin.debug.export=true")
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
    "loader" to sc.properties["deps.fabric_loader_min"],
    "java" to "JAVA_${requiredJava.majorVersion}"
)

tasks {
    processResources {
        resourceProps.forEach { (key, value) -> inputs.property(key, value) }
        filesMatching("fabric.mod.json") { expand(resourceProps) }
        filesMatching("*.mixins.json") { expand("java" to resourceProps["java"]!!) }

        exclude("META-INF/neoforge.mods.toml", "cobbleauth.neoforge.mixins.json")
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

    test {
        useJUnitPlatform()
    }

    register<Copy>("buildAndCollect") {
        group = "build"
        description = "Builds mod jars and copies results to build/libs/{mod version}/"

        from(loomx.modJar.flatMap { it.archiveFile }, loomx.modSourcesJar.flatMap { it.archiveFile })
        into(rootProject.layout.buildDirectory.file("libs/${sc.properties["mod.version"]}"))
    }
}
