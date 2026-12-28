use super::*;

/// What a conversion found that is worth a line, besides the snapshot.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Report {
    /// The converted folders, parents first, with the container each came
    /// from.
    pub folders: Vec<(String, String)>,
    /// Items per folder and collection.
    pub counts: BTreeMap<(String, &'static str), usize>,
    /// Fields left out, by collection and Panorama path, with a count.
    pub left_out: BTreeMap<(&'static str, String), usize>,
    /// Values the shape could not read (a `b` that is not `yes` or `no`),
    /// by collection and path.
    pub bad_values: BTreeMap<(&'static str, String), usize>,
    /// Attribute names left out, with a count.
    pub attributes: BTreeMap<String, usize>,
    /// One line per element, entry, or template area not converted.
    pub not_converted: Vec<String>,
    /// One line per device group whose template objects are converted into
    /// other folders than its own (`template_items`).
    pub placed: Vec<String>,
    /// Secrets that were under Panorama's default master key and are in
    /// the snapshot, and encrypted values that could not be read.
    pub secrets_read: usize,
    pub secrets_unread: usize,
    /// Lines of the default output about where the conversion put things
    /// and what that means in the tenant.
    pub notes: Vec<String>,
    /// Lines of the default output about something an import may fail on.
    pub warnings: Vec<String>,
    /// Names of zones and interfaces that converted rules name and that the
    /// conversion does not define in the rule's folder or above it, by
    /// collection and kind.
    pub template_names: BTreeMap<(&'static str, &'static str), BTreeSet<String>>,
    /// The zones and interfaces that the rules of a folder name and that
    /// the conversion defines only in folders below that folder (a zone
    /// that followed its interface down, `place_dependents`), by rule
    /// collection, kind, and the folder of the rules.
    pub template_names_below: BTreeMap<(&'static str, &'static str, String), BTreeSet<String>>,
    /// The objects that the rules of a folder name and that
    /// `place_dependents` moved to folders below that folder's line, by rule
    /// collection, the collection of the object, and the folder of the
    /// rules.
    pub moved_names: BTreeMap<(&'static str, &'static str, String), BTreeSet<String>>,
    /// With `--device-group`: what each folder is in the selection
    /// (`ROLE_SELECTED`, `ROLE_ABOVE`, or `ROLE_FOLDER_ONLY`). Empty
    /// without the flag.
    pub roles: BTreeMap<String, &'static str>,
    /// With `--device-group`: the number of device groups left out.
    pub left_out_groups: usize,
    /// The template stacks and templates that only left-out device groups
    /// (or, with `--device-group-only`, groups that keep only their folder)
    /// reference. They are left out by the user's choice, so they get no
    /// line about a stack no device group references.
    pub left_templates: BTreeSet<String>,
    /// With `--device-group-only`: the objects that converted objects name
    /// through a registry reference and that only `shared` or a device
    /// group whose content was left out defines, by the collection of the
    /// object that names them and the collection they are in.
    pub left_out_names: BTreeMap<(&'static str, &'static str), BTreeSet<String>>,
    /// With `--shared-needed`: the objects of a folder above a selected one
    /// that nothing kept names, by folder and collection.
    pub needed_left_out: BTreeMap<(String, &'static str), BTreeSet<String>>,
    /// The objects of `REFERENCED_KINDS` that no converted rule or object
    /// names through a field the conversion follows, by folder and
    /// collection (certificates apart, in `certificates`).
    pub unused: BTreeMap<(String, &'static str), BTreeSet<String>>,
    /// The converted certificates by folder, each with whether a converted
    /// object names it.
    pub certificates: BTreeMap<String, Vec<(String, bool)>>,
    /// What `--exclude` left out, as `<folder>/<collection>/<name>`.
    pub excluded: Vec<String>,
}

impl Report {
    /// The number of lines `render` with `verbose` gives about what was not
    /// converted.
    pub fn not_converted_count(&self) -> usize {
        self.not_converted.len()
            + self.left_out.len()
            + self.bad_values.len()
            + usize::from(!self.attributes.is_empty())
    }

    /// The text `convert` prints to stderr: the folders, the counts, the
    /// zones and interfaces the tenant must have, and one line that counts
    /// what was not converted, or with `verbose` a line for each of those.
    /// Every name goes through `printable`.
    pub fn render(&self, verbose: bool) -> String {
        let mut out = String::new();
        out.push_str("folders:\n");
        for (folder, from) in &self.folders {
            let role = match self.roles.get(folder) {
                Some(role) => format!(", {role}"),
                None => String::new(),
            };
            out.push_str(&format!(
                "  {} (from {}{role})\n",
                printable(folder),
                printable(from)
            ));
        }
        if self.left_out_groups > 0 {
            out.push_str(&format!(
                "  left out: {} device group(s) that --device-group does not cover\n",
                self.left_out_groups
            ));
        }
        out.push_str("converted:\n");
        let mut by_folder: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for ((folder, collection), n) in self.counts.iter().filter(|(_, n)| **n > 0) {
            by_folder
                .entry(folder)
                .or_default()
                .push(format!("{collection} {n}"));
        }
        for (folder, _) in &self.folders {
            let line = match by_folder.get(folder.as_str()) {
                Some(parts) => parts.join(", "),
                None => "nothing".to_string(),
            };
            out.push_str(&format!("  {}: {line}\n", printable(folder)));
        }
        for ((collection, kind), names) in &self.template_names {
            let names: Vec<String> = names
                .iter()
                .map(|n| format!("`{}`", printable(n)))
                .collect();
            out.push_str(&format!(
                "needed: {collection} name the {kind} {}, which the conversion does not define \
                 in the folder of the rule or above it; the tenant must have them there\n",
                names.join(", ")
            ));
        }
        for ((collection, target), names) in &self.left_out_names {
            let names: Vec<String> = names
                .iter()
                .map(|n| format!("`{}`", printable(n)))
                .collect();
            out.push_str(&format!(
                "needed: {collection} name the {target} {}, which `shared` or a device group \
                 above defines and --device-group-only left out; the tenant must have them in \
                 the folder of the object that names them or above it\n",
                names.join(", ")
            ));
        }
        for ((collection, kind, folder), names) in &self.template_names_below {
            let names: Vec<String> = names
                .iter()
                .map(|n| format!("`{}`", printable(n)))
                .collect();
            out.push_str(&format!(
                "needed: {collection} of folder `{}` name the {kind} {}, which the conversion \
                 defines only in folders below that folder, so the folder of the rule does not \
                 list them; a lab tenant took rules that name a zone their folder does not list\n",
                printable(folder),
                names.join(", ")
            ));
        }
        for ((collection, target, folder), names) in &self.moved_names {
            let names: Vec<String> = names
                .iter()
                .map(|n| format!("`{}`", printable(n)))
                .collect();
            out.push_str(&format!(
                "needed: {collection} of folder `{}` name the {target} {}, which went to the \
                 folders below that define what they name, so the folder of the rule does not \
                 list them; the tenant must have them in that folder or above it, or the rule \
                 names whatever the tenant holds under that name\n",
                printable(folder),
                names.join(", ")
            ));
        }
        if !self.excluded.is_empty() {
            let names: Vec<String> = self.excluded.iter().map(|n| printable(n)).collect();
            out.push_str(&format!(
                "excluded: {} object(s) left out with --exclude: {}\n",
                names.len(),
                names.join(", ")
            ));
        }
        if self.secrets_read > 0 {
            out.push_str(&format!(
                "secrets: {} secret(s) and private key(s) were under Panorama's default master \
                 key and are in the snapshot as plain text, so an import sends them; keep the \
                 snapshot as safe as the Panorama config\n",
                self.secrets_read
            ));
        }
        if self.secrets_unread > 0 {
            out.push_str(&format!(
                "secrets: {} encrypted value(s) are not under Panorama's default master key \
                 and could not be read; the objects that hold them are not created by an \
                 import\n",
                self.secrets_unread
            ));
        }
        for (folder, certs) in &self.certificates {
            let list = |named: bool| -> String {
                let names: Vec<String> = certs
                    .iter()
                    .filter(|(_, n)| *n == named)
                    .map(|(name, _)| format!("`{}`", printable(name)))
                    .collect();
                match names.is_empty() {
                    true => "none".to_string(),
                    false => names.join(", "),
                }
            };
            out.push_str(&format!(
                "certificates: folder `{}` holds {} certificate(s). One whose private key was \
                 under Panorama's default master key carries it; for any other, an import at \
                 a terminal asks for the key file when something uses the key. Named by \
                 converted objects: {}. Not named through a field the conversion follows: {}\n",
                printable(folder),
                certs.len(),
                list(true),
                list(false)
            ));
        }
        let unused: usize = self.unused.values().map(BTreeSet::len).sum();
        if unused > 0 && !verbose {
            out.push_str(&format!(
                "unused: {unused} object(s) that nothing in use names through a field the \
                 conversion follows (--verbose lists them; check one before you leave it out \
                 with --exclude)\n"
            ));
        }
        if verbose {
            for ((folder, collection), names) in &self.unused {
                let names: Vec<String> = names
                    .iter()
                    .map(|n| format!("`{}`", printable(n)))
                    .collect();
                out.push_str(&format!(
                    "unused: {}/{collection}: nothing in use names {} through a field the \
                     conversion follows. In use is a converted rule, other config, and what \
                     they name; an object only unused objects name is unused too. A few \
                     fields and expressions are not followed, and a rule that was not \
                     converted names nothing, so check before you leave one out\n",
                    printable(folder),
                    names.join(", ")
                ));
            }
        }
        for line in &self.notes {
            out.push_str(&format!("note: {line}\n"));
        }
        for line in &self.warnings {
            out.push_str(&format!("warning: {line}\n"));
        }
        if !verbose {
            let n = self.not_converted_count();
            if n > 0 {
                out.push_str(&format!(
                    "{n} Panorama parts or fields were not converted, most of them because SCM \
                     has no equivalent; run with --verbose to list them\n"
                ));
            }
            return out;
        }
        for line in &self.placed {
            out.push_str(&format!("placed: {line}\n"));
        }
        for line in &self.not_converted {
            out.push_str(&format!("not converted: {line}\n"));
        }
        for ((folder, collection), names) in &self.needed_left_out {
            let names: Vec<String> = names
                .iter()
                .map(|n| format!("`{}`", printable(n)))
                .collect();
            out.push_str(&format!(
                "left out: {}/{collection} (--shared-needed): {}\n",
                printable(folder),
                names.join(", ")
            ));
        }
        for ((collection, path), n) in &self.left_out {
            let why = LEFT_OUT_REASONS
                .iter()
                .find(|(p, _)| p == path)
                .map_or("SCM has no field for it", |(_, why)| why);
            out.push_str(&format!(
                "left out: {collection}: field `{}` ({n}), because {why}\n",
                printable(path)
            ));
        }
        for ((collection, path), n) in &self.bad_values {
            out.push_str(&format!(
                "left out: {collection}: field `{}` ({n}), whose value has an unexpected form\n",
                printable(path)
            ));
        }
        if !self.attributes.is_empty() {
            let parts: Vec<String> = self
                .attributes
                .iter()
                .map(|(name, n)| format!("`{}` ({n})", printable(name)))
                .collect();
            out.push_str(&format!(
                "left out: the XML attributes {}\n",
                parts.join(", ")
            ));
        }
        out
    }
}
