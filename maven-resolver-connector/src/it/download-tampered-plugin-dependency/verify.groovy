// A plugin's dependency is build tooling, which no goal can verify: the extension blocks it before the plugin runs
evaluate(new File(fixtures, 'common.groovy'))
def log = new File(basedir, 'build.log').text
assert !log.contains('NOT allowed from') : 'remote repository filtering, not Sigmund, refused an artifact'
def dir = localArtifactDir('tampered-lib')

assert log.contains('org.example.sigmund.it:tampered-lib:1.0 FAILED, action FAIL') : 'the tampered plugin dependency was not blocked'
assert log.contains('maven-compiler-plugin') : 'the failure was not in resolving the plugin'
assert !new File(dir, 'tampered-lib-1.0.jar').exists() : 'the blocked jar stayed in the local repository'
assert !new File(dir, 'tampered-lib-1.0.jar.asc').exists() : 'the blocked jar\'s signature stayed in the local repository'
