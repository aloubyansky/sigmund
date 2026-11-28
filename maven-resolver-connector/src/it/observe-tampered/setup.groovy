evaluate(new File(fixtures, 'common.groovy'))
new File(basedir, '.mvn/maven.config').text = '-Dsigmund.resolver.verify=observe\n'
true
