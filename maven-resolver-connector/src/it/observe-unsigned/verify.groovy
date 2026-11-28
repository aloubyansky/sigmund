// Observing reports what the policy would block, as an error, and lets the artifact through
evaluate(new File(fixtures, 'common.groovy'))
def log = new File(basedir, 'build.log').text
def dir = localArtifactDir('unsigned-lib')

assert log.contains('Sigmund observes') : 'the session did not observe'
assert log.contains('org.example.sigmund.it:unsigned-lib:1.0 NO_CLAIM, action FAIL') : 'the unsigned jar was not reported NO_CLAIM'
assert log.contains('(observed, not blocked)') : 'the verdict that would block was not reported as observed'
assert new File(dir, 'unsigned-lib-1.0.jar').isFile() : 'the observed jar was not kept'
assert log =~ /Sigmund verified \d+ artifacts \(observe\)/ : 'no session summary'
assert log.contains('org.example.sigmund.it:unsigned-lib:1.0 [would block]') : 'the summary did not list what the policy would block'

// The ITs of one Maven version share a local repository: leave no observed artifact for the next one to find
dir.deleteDir()
