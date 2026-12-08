allprojects {
    repositories {
        google()
        mavenCentral()
    }
}

val newBuildDir: Directory =
    rootProject.layout.buildDirectory
        .dir("../../build")
        .get()
rootProject.layout.buildDirectory.value(newBuildDir)

subprojects {
    val newSubprojectBuildDir: Directory = newBuildDir.dir(project.name)
    project.layout.buildDirectory.value(newSubprojectBuildDir)
}
subprojects {
    // Forcer compileSdk 37 sur tous les sous-projets (plugins Flutter) :
    // certains embarquent un compileSdk 33 trop ancien pour leurs
    // dependances androidx (androidx.fragment >= 1.7 exige compileSdk >= 34).
    // Via reflexion pour eviter une dependance au DSL AGP cote Kotlin.
    // NB : onlyIf pas encore evalue (:app l'est deja a ce stade, son
    // compileSdk est positionne directement dans app/build.gradle.kts).
    if (!project.state.executed) {
        afterEvaluate {
            val androidExt =
                extensions.findByName("android") ?: return@afterEvaluate
            try {
                androidExt.javaClass
                    .getMethod("setCompileSdkVersion", Integer.TYPE)
                    .invoke(androidExt, 37)
            } catch (_: Exception) {
                // Plugin sans setCompileSdkVersion(int) : ignorer.
            }
            // Lint vital : crash interne connu de l'outillage lint sur les
            // plugins (ex. :file_selector_android) — desactive pour la
            // livraison. Lint complet non requis pour un APK testable.
            tasks.matching { it.name.startsWith("lintVital") }.configureEach {
                enabled = false
            }
        }
    }
    project.evaluationDependsOn(":app")
}
