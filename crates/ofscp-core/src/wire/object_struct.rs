//! Wire objects read only from JSON objects.

/// Define a struct that derives what a wire object does, except that it is
/// read from a map and nothing else: a derived `Deserialize` would also read
/// an array, field by field, wherever the struct is nested.
macro_rules! object_struct {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $( $(#[$fmeta:meta])* pub $field:ident: $ty:ty, )+
        }
    ) => {
        #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
        $(#[$meta])*
        pub struct $name {
            $( $(#[$fmeta])* pub $field: $ty, )+
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                #[derive(serde::Deserialize)]
                $(#[$meta])*
                struct Fields {
                    $( $(#[$fmeta])* $field: $ty, )+
                }

                let Fields { $( $field, )+ } = super::object_only(d)?;
                Ok(Self { $( $field, )+ })
            }
        }
    };
}
pub(super) use object_struct;
