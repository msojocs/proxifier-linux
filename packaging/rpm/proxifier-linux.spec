Name:           proxifier-linux
Version:        0.1.1
Release:        1%{?dist}
Summary:        Native Linux eBPF transparent proxy client and traffic controller

License:        MIT OR Apache-2.0
URL:            https://github.com/msojocs/proxifier-linux
Source0:        %{name}-%{version}.tar.gz

Requires:       systemd
Requires:       polkit

%description
Proxifier for Linux is a native Linux transparent proxy client and fine-grained
traffic controller built with Rust, gpui-kit, and Linux eBPF (Aya).

%prep
%autosetup

%build
cargo xtask build --release

%install
install -Dm0755 target/release/proxifierd %{buildroot}%{_bindir}/proxifierd
install -Dm0755 target/release/proxifier-cli %{buildroot}%{_bindir}/proxifier-cli
install -Dm0755 target/release/proxifier-run %{buildroot}%{_bindir}/proxifier-run
install -Dm0755 target/release/proxifier-ui %{buildroot}%{_bindir}/proxifier-ui
install -Dm0644 target/bpfel-unknown-none/release/proxifier-ebpf %{buildroot}%{_prefix}/lib/proxifier/proxifier-ebpf
install -Dm0660 config.example.toml %{buildroot}%{_sysconfdir}/proxifier/config.toml
install -Dm0644 packaging/systemd/proxifierd.service %{buildroot}%{_unitdir}/proxifierd.service
install -Dm0644 packaging/systemd/proxifier-sysusers.conf %{buildroot}%{_sysusersdir}/proxifier.conf
install -Dm0644 packaging/systemd/proxifier-tmpfiles.conf %{buildroot}%{_tmpfilesdir}/proxifier.conf
install -Dm0644 packaging/polkit/org.proxifier.linux.policy %{buildroot}%{_datadir}/polkit-1/actions/org.proxifier.linux.policy
install -Dm0644 packaging/desktop/proxifier-ui.desktop %{buildroot}%{_datadir}/applications/proxifier-ui.desktop

%post
%sysusers_create_package %{name} packaging/systemd/proxifier-sysusers.conf
%tmpfiles_create_package %{name} packaging/systemd/proxifier-tmpfiles.conf
%systemd_post proxifierd.service

%preun
%systemd_preun proxifierd.service

%postun
%systemd_postun_with_restart proxifierd.service

%files
%{_bindir}/proxifierd
%{_bindir}/proxifier-cli
%{_bindir}/proxifier-run
%{_bindir}/proxifier-ui
%{_prefix}/lib/proxifier/proxifier-ebpf
%attr(0660, root, proxifier) %config(noreplace) %{_sysconfdir}/proxifier/config.toml
%{_unitdir}/proxifierd.service
%{_sysusersdir}/proxifier.conf
%{_tmpfilesdir}/proxifier.conf
%{_datadir}/polkit-1/actions/org.proxifier.linux.policy
%{_datadir}/applications/proxifier-ui.desktop
