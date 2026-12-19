use std::hint::black_box;

use buildcrab_backends::rpm::spec::parse_spec;
use criterion::{Criterion, criterion_group, criterion_main};

const SPEC: &str = "\
Name:           demo
Version:        1.2
Release:        3%{?dist}
Summary:        Demo
License:        MIT
Source0:        https://example.invalid/%{name}-%{version}.tar.gz
BuildRequires:  gcc >= 12
BuildRequires:  pkgconfig(foo)
BuildRequires:  ((alpha or beta) and gamma)

%description
Demo.

%package devel
Summary: Devel

%prep
%autosetup

%build
make

%install
make install

%files
/usr/bin/demo

%files devel
/usr/include/demo.h
";

fn bench_spec_parse(criterion: &mut Criterion) {
    criterion.bench_function("spec_parse", |bencher| {
        bencher.iter(|| black_box(parse_spec(black_box(SPEC)).unwrap()));
    });
}

criterion_group!(benches, bench_spec_parse);
criterion_main!(benches);
