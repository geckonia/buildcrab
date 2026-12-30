# Productcompose corpus

Synthetic corpus for the productcompose dual-run
leg: hello (packageset + milestone),
extra (flavor declaration in the recipe, coreutils
set), failing (a packageset package nothing provides:
the scheduler dispatches product deps as noinstall and
the composer aborts on the missing package), and
unresolvable (an iso base nothing provides: product
deps are noinstall, so stock dispatches it and the
composer aborts, a failed shape like failing).
Recipes name both
modelled leg architectures; the leg pool resolves
its own arch.
